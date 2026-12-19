-- Sign-in with an identity provider that a workspace administrator connects in Settings: Google,
-- or any OpenID Connect provider (Keycloak, Okta, Auth0). It sits beside the server's own
-- sign-in (a link, a password, a passkey), on a server without shared sign-in.

-- One connection of each kind per workspace. The client secret is sealed when the server has an
-- encryption secret. `revision` changes with every save: a sign-in that started under another
-- one is refused.
CREATE TABLE workspace_sign_in_providers (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('google', 'oidc')),
    issuer text NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 2048),
    client_id text NOT NULL CHECK (char_length(client_id) BETWEEN 1 AND 512),
    client_secret bytea NOT NULL,
    secret_sealed boolean NOT NULL,
    -- The name on the sign-in button. Google's is its own.
    label text CHECK (char_length(label) BETWEEN 1 AND 60),
    revision text NOT NULL UNIQUE,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, kind),
    UNIQUE (workspace_id, issuer),
    CHECK ((kind = 'oidc') = (label IS NOT NULL))
);

-- A sign-in that went to the provider and has not come back yet. Five minutes; only the browser
-- that started it can finish it. It goes with the connection it started under.
CREATE TABLE provider_sign_ins (
    state_digest bytea PRIMARY KEY CHECK (octet_length(state_digest) = 32),
    browser_digest bytea NOT NULL CHECK (octet_length(browser_digest) = 32),
    workspace_id text NOT NULL,
    kind text NOT NULL,
    revision text NOT NULL,
    pending jsonb NOT NULL,
    -- The session the browser had when it started, which the new one takes the place of.
    previous_session_digest bytea CHECK (octet_length(previous_session_digest) = 32),
    -- The address it started from, as the sign-in limits count it; without one when unknown.
    source text,
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '5 minutes',
    FOREIGN KEY (workspace_id, kind)
        REFERENCES workspace_sign_in_providers (workspace_id, kind) ON DELETE CASCADE
);
CREATE INDEX provider_sign_ins_expiry ON provider_sign_ins (expires_at);
CREATE INDEX provider_sign_ins_source ON provider_sign_ins (source, expires_at);

-- A session says how it was opened: by a password, a passkey, or a connected provider.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'sessions'::regclass AND contype = 'c'
          AND pg_get_expr(conbin, conrelid) LIKE '%local_method%'
    LOOP
        EXECUTE format('ALTER TABLE sessions DROP CONSTRAINT %I', c.conname);
    END LOOP;
    ALTER TABLE sessions ADD CONSTRAINT sessions_local_method_check
        CHECK (local_method IN ('password', 'passkey', 'provider'));
END $$;

-- Admit the settings event, keeping every event kind admitted so far, including those of
-- migrations that land alongside this one.
DO $$
DECLARE
    previous_check text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT previous_check
    FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L))',
        previous_check,
        'sign_in_providers_changed'
    );
END $$;
