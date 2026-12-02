CREATE TABLE github_collection_checkpoints (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    checkpoint timestamptz CHECK (isfinite(checkpoint)),
    PRIMARY KEY (workspace_id, installation_id, repository_id)
);

CREATE TABLE github_collection_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL,
    installation_id numeric(20, 0) NOT NULL,
    repository_id numeric(20, 0) NOT NULL,
    window_from timestamptz NOT NULL CHECK (isfinite(window_from)),
    window_until timestamptz NOT NULL CHECK (isfinite(window_until)),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    captured bigint NOT NULL CHECK (captured >= 0),
    check_ids text[] NOT NULL CHECK (cardinality(check_ids) = captured),
    failure jsonb CHECK (jsonb_typeof(failure) = 'string'),
    CHECK (window_from < window_until),
    FOREIGN KEY (workspace_id, installation_id, repository_id)
        REFERENCES github_collection_checkpoints (workspace_id, installation_id, repository_id)
);

CREATE UNIQUE INDEX github_collection_completed_window ON github_collection_runs
    (workspace_id, installation_id, repository_id, window_from, window_until)
    WHERE failure IS NULL;

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected'
));
