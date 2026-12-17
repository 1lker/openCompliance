-- The initial token ID is the stable account ID and owns the object grants.
-- Rotation never copies or reconstructs those grants.
CREATE TABLE service_accounts (
    workspace_id text NOT NULL,
    id bigint NOT NULL,
    name text NOT NULL,
    capabilities jsonb NOT NULL CHECK (jsonb_typeof(capabilities) = 'array'),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, id) REFERENCES api_tokens (workspace_id, id)
);

ALTER TABLE api_tokens
    ADD COLUMN service_account_id bigint,
    ADD COLUMN rotation_salt text CHECK (rotation_salt IS NULL OR
        (service_account_id IS NOT NULL AND rotation_salt ~ '^[0-9a-f]{64}$')),
    ADD COLUMN replaced boolean NOT NULL DEFAULT false,
    ADD FOREIGN KEY (workspace_id, service_account_id) REFERENCES service_accounts (workspace_id, id),
    ADD CHECK (NOT replaced OR (revoked_at IS NOT NULL AND service_account_id IS NOT NULL)),
    ADD CHECK (service_account_id IS NULL OR
        (NOT allows_record_changes AND scopes <@ ARRAY['read_status','push_results',
         'upload_evidence','record_changes','read_records','create_evidence',
         'run_connector_check','export_audit_handoff','rotate_token']::text[]));
CREATE UNIQUE INDEX service_account_current ON api_tokens (workspace_id, service_account_id)
    WHERE service_account_id IS NOT NULL AND NOT replaced;

ALTER TABLE access_events ADD COLUMN service_grant text,
    ADD CHECK ((kind IN ('service_grant_added','service_grant_revoked')) = (service_grant IS NOT NULL));
DO $$
DECLARE
    installed text;
    token_kinds text := format(
        'kind IN (%L, %L, %L, %L, %L, %L)',
        'service_rotation_replayed',
        'service_request_refused',
        'service_grant_added', 'service_grant_revoked',
        'service_token_rotated', 'service_token_limited'
    );
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check
                    CHECK ((%s) OR %s)', installed, token_kinds);

    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_api_token_target_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
    EXECUTE format('ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check
                    CHECK (CASE WHEN %s
                           THEN api_token_id IS NOT NULL AND ai_assistant_tool IS NULL
                           ELSE (%s) END)', token_kinds, installed);
END $$;
