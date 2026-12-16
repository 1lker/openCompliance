-- A comment/task grant never becomes a record grant, even when an outstanding
-- authorization code is exchanged after the upgrade or a client refreshes.
ALTER TABLE api_tokens
    ADD COLUMN allows_record_changes boolean NOT NULL DEFAULT false
    CHECK (NOT allows_record_changes OR 'ai_assistant_write' = ANY (scopes));

ALTER TABLE oauth_authorization_codes
    ADD COLUMN allows_record_changes boolean NOT NULL DEFAULT false
    CHECK (NOT allows_record_changes OR allows_changes);
