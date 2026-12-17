-- Give pre-existing receipts a full replay window from the upgrade.
ALTER TABLE api_token_record_writes
    ADD COLUMN expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '720 hours');
CREATE INDEX api_token_record_writes_expiry ON api_token_record_writes (expires_at);
