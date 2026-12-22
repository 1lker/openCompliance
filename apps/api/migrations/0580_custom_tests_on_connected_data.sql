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

-- Retiring a custom test closes its open remediation task with a note: no later run can. The
-- subject of such a task names the provider and the test, as in ["github", "custom.name", ...].
ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind IN ('github_scheduled_check', 'connector_check')
         AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        ((source_kind IN ('review_disposition', 'external_finding', 'vendor_finding', 'data_subject_request')
          OR (source_kind = 'connector_check'
              AND starts_with(source_id, '["github", "github.change-approval", ')))
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        ((source_kind IN ('vendor_finding', 'control_review', 'nonconformity', 'data_subject_request')
          OR (source_kind = 'connector_check'
              AND (starts_with(source_id, '["github", "github.change-approval", ')
                   OR source_id LIKE '["%", "custom.%')))
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('connector_check', 'github_scheduled_check')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NOT NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind = 'connector_check'
         AND proof_check_id IS NOT NULL AND proof_run_id IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NULL AND verified_at IS NOT NULL)
    );
