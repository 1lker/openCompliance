CREATE TABLE oidc_identities (
    workspace_id text NOT NULL,
    issuer text NOT NULL,
    subject text NOT NULL,
    member_id text NOT NULL,
    PRIMARY KEY (workspace_id, issuer, subject),
    UNIQUE (workspace_id, issuer, member_id),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);

ALTER TABLE sessions
    ADD COLUMN authentication_method text NOT NULL DEFAULT 'preview',
    ADD COLUMN identity_issuer text,
    ADD COLUMN identity_subject text,
    ADD COLUMN identity_acr text,
    ADD CHECK (
        (authentication_method = 'preview' AND identity_issuer IS NULL AND identity_subject IS NULL AND identity_acr IS NULL)
        OR
        (authentication_method = 'oidc' AND identity_issuer IS NOT NULL AND identity_subject IS NOT NULL AND identity_acr IS NOT NULL)
    ),
    ADD FOREIGN KEY (workspace_id, identity_issuer, identity_subject)
        REFERENCES oidc_identities (workspace_id, issuer, subject) ON DELETE CASCADE;
CREATE INDEX sessions_oidc_identity ON sessions (workspace_id, identity_issuer, identity_subject)
    WHERE authentication_method = 'oidc';

CREATE TABLE oidc_login_attempts (
    state_digest bytea PRIMARY KEY CHECK (octet_length(state_digest) = 32),
    workspace_id text NOT NULL,
    pending jsonb NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '5 minutes')
);
CREATE INDEX oidc_login_attempts_expiry ON oidc_login_attempts (expires_at);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN ('access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read', 'evidence_exported', 'oidc_identity_linked'));
