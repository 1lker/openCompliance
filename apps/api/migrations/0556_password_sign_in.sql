-- A member's own password and authenticator app, for servers that sign in without an identity
-- provider. A password alone never opens a session: the second step is a code from the app or
-- one of the member's one-time recovery codes.

CREATE TABLE member_passwords (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    -- Argon2id (version 0x13) of the password, with the parameters it was made with beside it,
    -- so they can be raised later while older rows still verify.
    password_hash bytea NOT NULL CHECK (octet_length(password_hash) = 32),
    password_salt bytea NOT NULL CHECK (octet_length(password_salt) = 16),
    memory_kib integer NOT NULL CHECK (memory_kib BETWEEN 8 AND 1048576),
    passes integer NOT NULL CHECK (passes BETWEEN 1 AND 16),
    lanes integer NOT NULL CHECK (lanes BETWEEN 1 AND 16),
    -- The authenticator secret (RFC 6238). Sealed under the server's encryption secret when the
    -- server has one; a server without one keeps it as it is and says so in `totp_sealed`.
    totp_secret bytea NOT NULL,
    totp_sealed boolean NOT NULL,
    -- The last 30-second step a code was accepted for: a code is never accepted twice.
    totp_last_step bigint NOT NULL DEFAULT 0,
    -- Empty until a first code from the app proves it is set up. Until then nobody signs in with
    -- this row, and setting up again replaces it.
    confirmed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    password_changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id),
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);

-- One-time recovery codes for a member whose authenticator app is gone. Only the SHA-256 digest
-- is kept; a used code is deleted.
CREATE TABLE member_recovery_codes (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    PRIMARY KEY (workspace_id, member_id, digest),
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES member_passwords (workspace_id, member_id) ON DELETE CASCADE
);

-- A browser that gave the right password and still owes the second step. The browser holds the
-- token in an HttpOnly cookie; only its digest is kept. Five minutes, five tries.
CREATE TABLE sign_in_challenges (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    failures smallint NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '5 minutes',
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES member_passwords (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX sign_in_challenges_member ON sign_in_challenges (workspace_id, member_id);

-- How a session without an identity provider was opened. Empty for a sign-in link or code.
ALTER TABLE sessions ADD COLUMN local_method text CHECK (local_method IN ('password', 'passkey'));

-- Admit the password events, keeping every event kind admitted so far, including those of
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
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L, %L, %L, %L))',
        previous_check,
        'password_set', 'password_changed', 'password_removed',
        'recovery_codes_replaced', 'recovery_code_used'
    );
END $$;
