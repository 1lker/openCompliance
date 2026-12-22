-- Custom tests on connected data: a custom rule that judges what the connectors already collected
-- instead of taking results from the team's own script. Its conditions name the source and what a
-- resource must meet; its controls are the ones it checks. Both belong to the definition, so each
-- version keeps them and an earlier result shows the conditions that produced it. A rule without
-- conditions is still reported by a script.
ALTER TABLE custom_rules
    ADD COLUMN conditions jsonb CHECK (jsonb_typeof(conditions) = 'object'),
    ADD COLUMN control_ids bigint[] NOT NULL DEFAULT '{}'
        CHECK (array_position(control_ids, NULL) IS NULL),
    ADD CONSTRAINT custom_rules_controls_need_conditions
        CHECK (conditions IS NOT NULL OR cardinality(control_ids) = 0);

ALTER TABLE custom_rule_versions
    ADD COLUMN conditions jsonb CHECK (jsonb_typeof(conditions) = 'object'),
    ADD COLUMN control_ids bigint[] NOT NULL DEFAULT '{}'
        CHECK (array_position(control_ids, NULL) IS NULL);

CREATE OR REPLACE FUNCTION custom_rule_first_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO custom_rule_versions (workspace_id, rule_id, version, title, description,
                                      passes_when, fails_when, cadence_hours, conditions,
                                      control_ids, recorded_by_member_id, recorded_at, request_id)
    VALUES (NEW.workspace_id, NEW.id, NEW.version, NEW.title, NEW.description, NEW.passes_when,
            NEW.fails_when, NEW.cadence_hours, NEW.conditions, NEW.control_ids,
            NEW.created_by_member_id, NEW.created_at, NEW.request_id);
    RETURN NULL;
END;
$$;

-- A result Open Compliance worked out itself has no token, key or request; a pushed one has all
-- three. `evaluation` keeps what was judged: when the data was collected, how many resources
-- passed and which ones did not.
ALTER TABLE custom_rule_results
    ALTER COLUMN api_token_id DROP NOT NULL,
    ALTER COLUMN idempotency_key DROP NOT NULL,
    ALTER COLUMN request_digest DROP NOT NULL,
    ADD COLUMN evaluation jsonb CHECK (jsonb_typeof(evaluation) = 'object'),
    ADD CONSTRAINT custom_rule_results_source_check CHECK (
        num_nonnulls(api_token_id, idempotency_key, request_digest)
            = CASE WHEN evaluation IS NULL THEN 3 ELSE 0 END
    );
