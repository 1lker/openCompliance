-- A forgotten password, reset by email. The link alone changes nothing: whoever opens it also
-- owes the member's second step (a code from their authenticator app, or a recovery code).

-- A reset link that was emailed and not used yet. Only the digest of its one-time code is kept.
-- One per member: a new link takes the place of the one before. Thirty minutes, five tries at
-- the second step. It goes with the password it was made for.
CREATE TABLE password_resets (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    -- The email the link went to, lower case: a member whose email has changed since has no use
    -- for it.
    email text NOT NULL CHECK (email = lower(email) AND char_length(email) BETWEEN 1 AND 254),
    failures smallint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT statement_timestamp() + interval '30 minutes',
    PRIMARY KEY (workspace_id, member_id),
    FOREIGN KEY (workspace_id, member_id)
        REFERENCES member_passwords (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX password_resets_expiry ON password_resets (expires_at);

-- Admit the reset events, keeping every event kind admitted so far, including those of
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
        'password_reset_requested', 'password_reset'
    );
END $$;
