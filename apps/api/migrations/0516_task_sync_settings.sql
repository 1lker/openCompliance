-- Task sync an administrator sets up in the app instead of the server's JSON file: one row per
-- provider (Linear, Asana, or Slack commands). The write credential and the signing secret are
-- sealed with the server encryption secret (purpose connector-setting, AAD
-- 'task-sync/v1' NUL workspace NUL provider NUL field) and never returned. `users` maps each
-- provider user ID to one member ID; `links` pairs a local record with one remote record.
CREATE TABLE task_sync_settings (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    provider text NOT NULL CHECK (provider IN ('linear', 'asana', 'slack')),
    sealed_token bytea CHECK (octet_length(sealed_token) BETWEEN 1 AND 8192),
    sealed_secret bytea NOT NULL CHECK (octet_length(sealed_secret) BETWEEN 1 AND 8192),
    open_state text CHECK (length(open_state) BETWEEN 1 AND 200),
    done_state text CHECK (length(done_state) BETWEEN 1 AND 200),
    team text CHECK (length(team) BETWEEN 1 AND 200),
    users jsonb NOT NULL CHECK (jsonb_typeof(users) = 'object'),
    links jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(links) = 'array'),
    updated_by_member_id text NOT NULL CHECK (btrim(updated_by_member_id) <> ''),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, provider),
    CHECK ((provider = 'slack') = (sealed_token IS NULL)),
    CHECK ((provider = 'slack') = (team IS NOT NULL)),
    CHECK ((provider = 'linear') = (open_state IS NOT NULL AND done_state IS NOT NULL)),
    CHECK (provider <> 'slack' OR links = '[]'::jsonb)
);
