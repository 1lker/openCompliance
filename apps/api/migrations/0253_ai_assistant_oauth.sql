-- AI assistant sign-in (OAuth 2.1, IAN-930 follow-up): ChatGPT, claude.ai and other MCP clients
-- that cannot send a pasted token connect by signing the member in. The client registers itself
-- (RFC 7591), the member allows it in Settings, and the client trades the one-time code (with
-- PKCE) for an AI assistant token of that member and a refresh token. The connection is one row of
-- api_tokens, listed and revoked with the member's other AI assistant tokens.

-- An access token drawn through sign-in lapses within the hour; the client draws the next one with
-- its refresh token, on the same api_tokens row. Tokens a member pastes leave it null.
ALTER TABLE api_tokens ADD COLUMN secret_expires_at timestamptz;

-- Clients that registered themselves. Registration needs no session, so a client says nothing
-- but its name and where the member's browser returns; a client is public and proves each code
-- with PKCE instead of a secret.
CREATE TABLE oauth_clients (
    id text PRIMARY KEY CHECK (id ~ '^occ_[0-9a-f]{32}$'),
    name text NOT NULL CHECK (name <> '' AND btrim(name) = name AND char_length(name) <= 200),
    redirect_uris text[] NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 5),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
CREATE INDEX oauth_clients_created ON oauth_clients (created_at);

-- A member allowed a client: the one-time code the client trades for a token, minutes long. The
-- server keeps its keyed digest, never the code.
CREATE TABLE oauth_authorization_codes (
    code_digest bytea PRIMARY KEY CHECK (octet_length(code_digest) = 32),
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    member_id text NOT NULL,
    client_id text NOT NULL REFERENCES oauth_clients (id),
    redirect_uri text NOT NULL,
    -- The PKCE S256 challenge: base64url of a SHA-256 digest.
    code_challenge text NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    -- The token the code was traded for. A code presented again revokes it.
    api_token_id bigint,
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id),
    CHECK (expires_at > created_at),
    CHECK ((used_at IS NULL) = (api_token_id IS NULL))
);
CREATE INDEX oauth_authorization_codes_expiry ON oauth_authorization_codes (expires_at);

-- The refresh token of a connection. Each refresh replaces it and the access token together.
CREATE TABLE oauth_grants (
    workspace_id text NOT NULL,
    api_token_id bigint NOT NULL,
    client_id text NOT NULL REFERENCES oauth_clients (id),
    refresh_public_id text NOT NULL UNIQUE CHECK (refresh_public_id ~ '^[0-9a-f]{16}$'),
    refresh_digest bytea NOT NULL CHECK (octet_length(refresh_digest) = 32),
    PRIMARY KEY (workspace_id, api_token_id),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id)
);
