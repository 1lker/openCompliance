-- Whether one requirement of a framework applies to the workspace, as a member decided with a reason. Rows are
-- only added; the newest one counts, and a decision that the requirement applies takes the one before it back.
CREATE TABLE requirement_applicability_decisions (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    requirement_id bigint NOT NULL,
    applies boolean NOT NULL,
    reason text CHECK (length(reason) BETWEEN 1 AND 2000),
    decided_by_member_id text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, requirement_id) REFERENCES framework_pack_requirements (workspace_id, id),
    CHECK (applies OR reason IS NOT NULL)
);
CREATE INDEX requirement_applicability_decisions_latest
    ON requirement_applicability_decisions (workspace_id, requirement_id, id DESC);

-- The requirements of a workspace that do not apply, with who decided it, when and why, from the records made
-- before p_before (now when it is null). Annex A of ISO/IEC 27001 is decided in the Statement of Applicability:
-- what its newest approved version leaves out.
CREATE FUNCTION requirements_not_applicable(p_workspace text, p_before timestamptz)
RETURNS TABLE (requirement_id bigint, reason text, decided_by_member_id text, decided_at timestamptz,
               in_statement boolean)
LANGUAGE sql STABLE AS $$
    SELECT latest.requirement_id, latest.reason, latest.decided_by_member_id, latest.decided_at, false
    FROM (
        SELECT DISTINCT ON (decision.requirement_id) decision.*
        FROM requirement_applicability_decisions decision
        WHERE decision.workspace_id = p_workspace AND (p_before IS NULL OR decision.decided_at < p_before)
        ORDER BY decision.requirement_id, decision.id DESC
    ) latest
    WHERE NOT latest.applies
    UNION ALL
    SELECT requirement.id, entry.justification, statement.approved_by_member_id, statement.approved_at, true
    FROM (
        SELECT version.workspace_id, version.id, version.approved_by_member_id, version.approved_at
        FROM iso27001_soa_versions version
        WHERE version.workspace_id = p_workspace AND version.status = 'approved'
          AND (p_before IS NULL OR version.approved_at < p_before)
        ORDER BY version.version_number DESC LIMIT 1
    ) statement
    JOIN iso27001_soa_entries entry
      ON (entry.workspace_id, entry.soa_version_id) = (statement.workspace_id, statement.id)
     AND NOT entry.applicable
    JOIN framework_packs pack
      ON pack.workspace_id = statement.workspace_id AND pack.origin = 'shipped'
     AND pack.framework = 'iso-iec-27001' AND pack.edition = '2022'
    JOIN framework_pack_requirements requirement
      ON (requirement.workspace_id, requirement.pack_id) = (pack.workspace_id, pack.id)
     AND requirement.identifier = entry.annex_a_code
$$;

-- program_record names the requirement of either new kind, as {"id": text, "displayName": text}.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        installed, 'framework_requirement_not_applicable', 'framework_requirement_applicable_again'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind IN (%L, %L)
                 THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                 ELSE (%s)
             END)',
        'framework_requirement_not_applicable', 'framework_requirement_applicable_again', installed
    );
END $$;
