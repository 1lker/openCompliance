-- Apps that a connected identity provider lists, kept only to suggest vendors the register does not
-- name yet. They hold no person, no account and no count of people.
CREATE TABLE vendor_app_sources (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    provider text NOT NULL CHECK (provider IN ('okta', 'entra')),
    -- What the last read of the app list came to: read, refused for want of the optional permission,
    -- or failed, which keeps the apps read before.
    state text NOT NULL CHECK (state IN ('read', 'not_granted', 'failed')),
    checked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, provider)
);

CREATE TABLE vendor_app_sightings (
    workspace_id text NOT NULL,
    provider text NOT NULL,
    -- The app's name reduced to its letters and digits: the same app under two spellings is one.
    app_key text NOT NULL CHECK (char_length(app_key) BETWEEN 1 AND 160),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 160),
    -- An app the organisation set up itself, which is suggested only when the starter catalog knows its name.
    is_custom boolean NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, provider, app_key),
    FOREIGN KEY (workspace_id, provider) REFERENCES vendor_app_sources (workspace_id, provider)
);

-- What someone decided about a suggestion. A decided one is not suggested again.
CREATE TABLE vendor_suggestion_decisions (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- 'catalog:' and a starter catalog vendor ID, or 'app:' and an app key.
    suggestion_key text NOT NULL CHECK (char_length(suggestion_key) BETWEEN 5 AND 200),
    -- The name it was suggested under, so a dismissed one can still be listed when its source is gone.
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 160),
    decision text NOT NULL CHECK (decision IN ('added', 'dismissed')),
    decided_by_member_id text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, suggestion_key)
);
