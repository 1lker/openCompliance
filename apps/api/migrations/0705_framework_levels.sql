-- The level of a framework the workspace works towards, such as the moderate baseline of NIST SP 800-53, as a member
-- chose it. Rows are only added; the newest one counts, and one without a level counts every requirement again.
CREATE TABLE framework_level_choices (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    pack_id bigint NOT NULL,
    level text,
    with_privacy boolean NOT NULL DEFAULT false,
    -- The marks in the framework's own data that belong to the level, as they were when it was chosen.
    accepted text[] NOT NULL,
    chosen_by_member_id text NOT NULL,
    chosen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, pack_id) REFERENCES framework_packs (workspace_id, id),
    CHECK (CASE WHEN level IS NULL THEN cardinality(accepted) = 0 AND NOT with_privacy
                ELSE cardinality(accepted) > 0 END)
);
CREATE INDEX framework_level_choices_latest ON framework_level_choices (workspace_id, pack_id, id DESC);

-- The levels a requirement belongs to, as its framework marks them; null when the framework marks none for it, and
-- empty when the framework says that it belongs to none.
CREATE FUNCTION requirement_level_marks(details jsonb) RETURNS text[]
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN jsonb_typeof(details->'baselines') = 'array'
            THEN ARRAY(SELECT jsonb_array_elements_text(details->'baselines'))
        WHEN jsonb_typeof(details->'maturityLevels') = 'array'
            THEN ARRAY(SELECT jsonb_array_elements_text(details->'maturityLevels'))
        WHEN details->>'criticalityLevel' IS NOT NULL
            THEN regexp_split_to_array(details->>'criticalityLevel', '\s*,\s*')
        WHEN details->>'level' IS NOT NULL
            THEN regexp_split_to_array(details->>'level', '\s*,\s*')
        -- FedRAMP names the classes a rule binds, "20x MUST: B,C,D; MAY: A" or "Rev5 (B,C,D)". One that only may
        -- follow it is not bound, and a rule for the whole program names no class.
        ELSE string_to_array(substring(details->>'riskClass' FROM '(?:MUST: |\()([A-D](?:,[A-D])*)'), ',')
    END
$$;

-- The requirements outside the level chosen for their framework, by the choices made before p_before (now when it is
-- null). One the framework gives no level always counts.
CREATE FUNCTION requirements_outside_level(p_workspace text, p_before timestamptz)
RETURNS TABLE (requirement_id bigint)
LANGUAGE sql STABLE AS $$
    SELECT requirement.id
    FROM (
        SELECT DISTINCT ON (choice.pack_id) choice.pack_id, choice.level, choice.accepted
        FROM framework_level_choices choice
        WHERE choice.workspace_id = p_workspace AND (p_before IS NULL OR choice.chosen_at < p_before)
        ORDER BY choice.pack_id, choice.id DESC
    ) latest
    JOIN framework_pack_requirements requirement
      ON (requirement.workspace_id, requirement.pack_id) = (p_workspace, latest.pack_id)
    WHERE latest.level IS NOT NULL AND NOT requirement_level_marks(requirement.details) && latest.accepted
$$;

-- Every requirement that does not count for the workspace: decided one by one, or outside the chosen level.
CREATE FUNCTION requirements_left_out(p_workspace text, p_before timestamptz)
RETURNS TABLE (requirement_id bigint)
LANGUAGE sql STABLE AS $$
    SELECT requirement_id FROM requirements_not_applicable(p_workspace, p_before)
    UNION
    SELECT requirement_id FROM requirements_outside_level(p_workspace, p_before)
$$;

-- program_record names the framework, as {"id": text, "displayName": text}.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind = %L)',
        installed, 'framework_level_chosen');
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_program_record_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_program_record_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_program_record_check CHECK (
             CASE WHEN kind = %L
                 THEN program_record IS NOT NULL AND jsonb_typeof(program_record) = ''object''
                 ELSE (%s)
             END)',
        'framework_level_chosen', installed
    );
END $$;
