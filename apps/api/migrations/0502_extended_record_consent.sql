-- A token or outstanding authorization code issued under the original list
-- of ten record types keeps exactly that grant, including across refresh.
ALTER TABLE api_tokens
    ADD COLUMN allows_extended_records boolean NOT NULL DEFAULT false
    CHECK (NOT allows_extended_records OR allows_record_changes);

ALTER TABLE oauth_authorization_codes
    ADD COLUMN allows_extended_records boolean NOT NULL DEFAULT false
    CHECK (NOT allows_extended_records OR allows_record_changes);

-- Only for MCP writes whose browser handler has no native request ID.
-- The connection owns the receipts. Neither arguments nor results are stored.
CREATE TABLE ai_assistant_write_receipts (
    workspace_id text NOT NULL,
    api_token_id bigint NOT NULL,
    key_digest text NOT NULL,
    request_digest text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '720 hours'),
    PRIMARY KEY (workspace_id, api_token_id, key_digest),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id) ON DELETE CASCADE
);
CREATE INDEX ai_assistant_write_receipts_expiry ON ai_assistant_write_receipts (expires_at);
