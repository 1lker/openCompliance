-- Consent expires with its originating session. Recovery already excludes session rows.
ALTER TABLE sessions
    ADD COLUMN google_state_digest bytea,
    ADD COLUMN google_pkce_verifier text,
    ADD COLUMN google_consent_scope bytea,
    ADD COLUMN google_consent_expires_at timestamptz,
    ADD CONSTRAINT google_consent_complete CHECK (
        num_nonnulls(google_state_digest, google_pkce_verifier, google_consent_scope, google_consent_expires_at) IN (0,4)
    );

CREATE TABLE google_directory_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces(id),
    member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    receipt jsonb NOT NULL
);
CREATE INDEX google_directory_runs_by_workspace ON google_directory_runs(workspace_id,id DESC);
