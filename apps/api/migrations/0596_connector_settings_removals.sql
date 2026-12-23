-- When a member removed the settings the app saved for a connector. Nothing can confirm a pass read
-- before then, so it stops counting; a connection set up afterwards starts with its own results.
CREATE TABLE connector_settings_removals (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL,
    removed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    removed_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, provider, removed_at)
);
