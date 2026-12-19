-- Passkeys: a member signs in with one touch on a device that holds a key made for this server.
-- The device checks it is them (a fingerprint, a face, its PIN) and signs the server's challenge;
-- the server keeps only the public key.

CREATE TABLE member_passkeys (
    id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    -- What the device calls the key. It says whose key signed a challenge, so no two members
    -- share one.
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    -- What the device calls the member: random, the same for all of one member's passkeys, and
    -- nothing that names them.
    user_handle bytea NOT NULL CHECK (octet_length(user_handle) = 16),
    -- The public key with its algorithm, signature counter and backup flags, as the passkey
    -- library keeps it. Nothing in it is secret.
    passkey jsonb NOT NULL,
    -- The member's own name for it.
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    last_used_at timestamptz,
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX member_passkeys_member ON member_passkeys (workspace_id, member_id);

-- A signed-in member who has asked to add a passkey and whose device still owes its answer.
-- One at a time for a member, for five minutes.
CREATE TABLE passkey_registrations (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    user_handle bytea NOT NULL CHECK (octet_length(user_handle) = 16),
    state jsonb NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '5 minutes',
    PRIMARY KEY (workspace_id, member_id),
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);

-- A browser that has asked to sign in with a passkey and still owes its device's answer. The
-- browser holds the token in the HttpOnly sign-in step cookie; only its digest is kept. Five
-- minutes, one answer.
CREATE TABLE passkey_sign_ins (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    state jsonb NOT NULL,
    -- The address that asked, where the server knows it: one address keeps few open at once.
    source text,
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '5 minutes'
);
CREATE INDEX passkey_sign_ins_expiry ON passkey_sign_ins (expires_at);
CREATE INDEX passkey_sign_ins_source ON passkey_sign_ins (source) WHERE source IS NOT NULL;

-- Admit the passkey events, keeping every event kind admitted so far, including those of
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
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        previous_check,
        'passkey_added', 'passkey_removed'
    );
END $$;
