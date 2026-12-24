-- The refresh tokens a connection has already traded. One presented again within its retry window
-- gets the same answer; later it ends the connection.
CREATE TABLE oauth_used_refresh_tokens (
    refresh_public_id text PRIMARY KEY CHECK (refresh_public_id ~ '^[0-9a-f]{16}$'),
    refresh_digest bytea NOT NULL CHECK (octet_length(refresh_digest) = 32),
    workspace_id text NOT NULL,
    api_token_id bigint NOT NULL,
    -- With the used token and the server's key, gives the tokens it was traded for again. It gives
    -- nothing on its own.
    successor_salt text NOT NULL CHECK (successor_salt ~ '^[0-9a-f]{64}$'),
    used_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES oauth_grants (workspace_id, api_token_id)
);
CREATE INDEX oauth_used_refresh_tokens_connection
    ON oauth_used_refresh_tokens (workspace_id, api_token_id, used_at);
