CREATE TABLE github_scope_observations (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    installation_id numeric(20, 0) NOT NULL CHECK (installation_id BETWEEN 1 AND 18446744073709551615),
    repository text NOT NULL CHECK (length(repository) BETWEEN 3 AND 256 AND repository ~ '^[a-z0-9._-]+/[a-z0-9._-]+$'),
    repository_id numeric(20, 0) NOT NULL CHECK (repository_id BETWEEN 1 AND 18446744073709551615),
    verified_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(verified_at)),
    PRIMARY KEY (workspace_id, installation_id, repository)
);

CREATE INDEX github_collection_scope_recent ON github_collection_runs
    (workspace_id, installation_id, repository_id, id DESC);
