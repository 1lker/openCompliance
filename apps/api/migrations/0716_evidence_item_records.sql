-- An approved record of the program that stands behind an evidence item: a policy, or the
-- workspace's ISO 27001 Statement of Applicability. A link names the record, never one version:
-- the version in force is read when the item is read. Removing a link ends it and keeps it as
-- history. A link the shipped template made certain has `matched_by_template` and no member.
CREATE TABLE control_evidence_item_records (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    item_id bigint NOT NULL,
    control_id bigint NOT NULL,
    kind text NOT NULL CHECK (kind IN ('policy', 'statement')),
    policy_id bigint,
    matched_by_template boolean NOT NULL DEFAULT false,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text,
    request_id text,
    unlinked_at timestamptz,
    unlinked_by_member_id text,
    unlink_request_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, linked_by_member_id, request_id),
    UNIQUE (workspace_id, unlinked_by_member_id, unlink_request_id),
    FOREIGN KEY (workspace_id, control_id, item_id)
        REFERENCES control_evidence_items (workspace_id, control_id, id),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id),
    CHECK ((kind = 'policy') = (policy_id IS NOT NULL)),
    CHECK (num_nonnulls(linked_by_member_id, request_id) = CASE WHEN matched_by_template THEN 0 ELSE 2 END),
    CHECK (num_nonnulls(unlinked_at, unlinked_by_member_id, unlink_request_id) IN (0, 3)),
    CHECK (unlinked_at >= linked_at)
);

-- At most one current link between an item and a record.
CREATE UNIQUE INDEX control_evidence_item_records_current
    ON control_evidence_item_records (workspace_id, item_id, kind, policy_id) NULLS NOT DISTINCT
    WHERE unlinked_at IS NULL;

CREATE INDEX control_evidence_item_records_control
    ON control_evidence_item_records (workspace_id, control_id);

CREATE INDEX control_evidence_item_records_policy
    ON control_evidence_item_records (workspace_id, policy_id);

-- The approved version of a linked record that stands at the end of the day before
-- `recorded_before`, or today when that is NULL, with the day it is evidence for: the day a
-- policy's version took effect or was last reviewed without a change, and the day a statement
-- was approved. No row while there is none, so a retired policy stands behind nothing.
CREATE FUNCTION evidence_item_record_in_force(workspace text, policy bigint, recorded_before timestamptz)
RETURNS TABLE (record_id bigint, version integer, title text, evidence_on date)
LANGUAGE sql STABLE AS $$
(SELECT publication.policy_id, publication.revision, draft.title,
        GREATEST(publication.effective_from, (
            SELECT max((periodic.reviewed_at AT TIME ZONE 'UTC')::date)
            FROM program_policy_periodic_reviews periodic
            WHERE (periodic.workspace_id, periodic.policy_id, periodic.revision)
                = (publication.workspace_id, publication.policy_id, publication.revision)
              AND (recorded_before IS NULL OR periodic.reviewed_at < recorded_before)
        ))
 FROM program_policy_publications publication
 JOIN program_policies owner
   ON (owner.workspace_id, owner.id) = (publication.workspace_id, publication.policy_id)
 JOIN program_policy_revisions draft
   ON (draft.workspace_id, draft.policy_id, draft.revision)
    = (publication.workspace_id, publication.policy_id, publication.revision)
 WHERE (publication.workspace_id, publication.policy_id) = (workspace, policy)
   AND (owner.retired_at IS NULL OR owner.retired_at >= recorded_before)
   AND publication.effective_from <= (
       COALESCE(recorded_before - interval '1 microsecond', statement_timestamp()) AT TIME ZONE 'UTC'
   )::date
   AND (recorded_before IS NULL OR publication.published_at < recorded_before)
 ORDER BY publication.effective_from DESC, publication.revision DESC LIMIT 1)
UNION ALL
(SELECT statement.id, statement.version_number, statement.title,
        (statement.approved_at AT TIME ZONE 'UTC')::date
 FROM iso27001_soa_versions statement
 WHERE policy IS NULL AND statement.workspace_id = workspace AND statement.status = 'approved'
   AND (recorded_before IS NULL OR statement.approved_at < recorded_before)
 ORDER BY statement.version_number DESC LIMIT 1)
$$;

-- A file already attached to the control can be linked to an item without attaching it again, so
-- the link keeps the request that made it. Older links were made with their attachment.
ALTER TABLE control_evidence_item_documents ADD COLUMN request_id text;
CREATE UNIQUE INDEX control_evidence_item_documents_request
    ON control_evidence_item_documents (workspace_id, linked_by_member_id, request_id);

-- Shipped items that ask for the very policy a shipped template writes. `policyTemplate` in
-- starter-controls/evidence-items.json holds the same pairs for policies published from now on.
INSERT INTO control_evidence_item_records (workspace_id, item_id, control_id, kind, policy_id, matched_by_template)
SELECT item.workspace_id, item.id, item.control_id, 'policy', policy.id, true
FROM (VALUES
    ('security-policy/information-security-policy', 'information-security-policy'),
    ('risk-management-policy/risk-management-policy', 'risk-management-policy'),
    ('access-control-rules/access-control-policy', 'access-control-policy'),
    ('change-management-policy/change-management-policy', 'change-management-policy'),
    ('logging-and-monitoring-policy/logging-and-monitoring-policy', 'logging-and-monitoring-policy'),
    ('business-continuity-policy/business-continuity-policy', 'business-continuity-policy'),
    ('business-continuity/business-continuity-policy', 'business-continuity-policy'),
    ('supplier-security-policy/supplier-security-policy', 'supplier-security-policy'),
    ('supplier-security/supplier-security-policy', 'supplier-security-policy'),
    ('acceptable-use/acceptable-use-policy', 'acceptable-use-policy'),
    ('backup-policy/backup-policy', 'backup-policy'),
    ('backups/backup-policy', 'backup-policy'),
    ('data-protection-policy/data-protection-policy', 'data-protection-policy'),
    ('security-policy/data-protection-policy', 'data-protection-policy'),
    ('code-of-conduct/code-of-conduct', 'code-of-conduct-policy'),
    ('asset-inventory/asset-management-policy', 'asset-management-policy'),
    ('encryption/cryptography-policy', 'cryptography-and-key-management-policy'),
    ('secure-development/secure-development-policy', 'secure-development-policy'),
    ('vulnerability-management/vulnerability-policy', 'vulnerability-management-policy'),
    ('endpoint-management/endpoint-policy', 'endpoint-and-remote-working-policy'),
    ('remote-working/remote-working-policy', 'endpoint-and-remote-working-policy'),
    ('data-storage-and-disposal-governance/storage-and-disposal-policy', 'kvkk-personal-data-storage-and-disposal-policy'),
    ('special-category-data-security/special-category-security-policy', 'kvkk-special-category-data-security-policy')
) AS pair (library_item_id, template_id)
JOIN control_evidence_items item ON item.library_item_id = pair.library_item_id
JOIN program_policies policy
  ON (policy.workspace_id, policy.template_id) = (item.workspace_id, pair.template_id)
WHERE policy.retired_at IS NULL
  AND EXISTS (SELECT 1 FROM program_policy_publications publication
              WHERE (publication.workspace_id, publication.policy_id) = (policy.workspace_id, policy.id));

INSERT INTO control_evidence_item_records (workspace_id, item_id, control_id, kind, matched_by_template)
SELECT item.workspace_id, item.id, item.control_id, 'statement', true
FROM control_evidence_items item
WHERE item.library_item_id = 'risk-assessment/statement-of-applicability'
  AND EXISTS (SELECT 1 FROM iso27001_soa_versions statement
              WHERE statement.workspace_id = item.workspace_id AND statement.status = 'approved');

-- control_evidence_unlinked: a member ended the link between an evidence item and its record.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'control_evidence_unlinked'
    );
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_control_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
             CASE WHEN kind = %L
                 THEN control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
                      AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
                      AND audit_item_id IS NULL AND applicability_statement_id IS NULL
                 ELSE (%s)
             END)',
        'control_evidence_unlinked', installed
    );
END $$;
