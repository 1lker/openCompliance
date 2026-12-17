-- 0448 added an unnamed allow-list. Locate it by its expression, preserving
-- unrelated constraints (including the personal token and MCP checks).
DO $$
DECLARE
    installed text;
    restriction name;
BEGIN
    SELECT conname INTO STRICT restriction FROM pg_constraint
    WHERE conrelid = 'api_tokens'::regclass AND contype = 'c'
      AND pg_get_expr(conbin, conrelid) LIKE '%service_account_id%scopes%rotate_token%';
    EXECUTE format('ALTER TABLE api_tokens DROP CONSTRAINT %I', restriction);
    ALTER TABLE api_tokens ADD CONSTRAINT service_account_scopes CHECK (
        service_account_id IS NULL OR (NOT allows_record_changes AND scopes <@ ARRAY[
        'read_status','push_results','upload_evidence','record_changes','read_records',
        'create_evidence','run_connector_check','export_audit_handoff','rotate_token',
        'write_controls','write_risks','write_policies','write_vendors','write_tasks']::text[]));

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid='access_events'::regclass AND conname='access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
        CHECK ((%s) OR kind = %L)', installed, 'api_token_record_written');

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid='access_events'::regclass AND conname='access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
        CHECK (CASE WHEN kind = %L THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                    ELSE (%s) END)', 'api_token_record_written', installed);
END $$;

-- Store only a receipt. Replaying a write never grants read access to the record.
CREATE TABLE api_token_record_writes (
    workspace_id text NOT NULL,
    api_token_id bigint NOT NULL,
    idempotency_key text NOT NULL,
    request_digest bytea NOT NULL,
    record_id text NOT NULL,
    version integer NOT NULL,
    PRIMARY KEY (workspace_id, api_token_id, idempotency_key),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id)
);
