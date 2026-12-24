-- How long a workspace keeps the cookie choices of its website visitors (Settings > Evidence retention). No row and
-- NULL both keep them: nothing is deleted until the workspace chooses a period.
CREATE TABLE workspace_cookie_consent_retention (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
    retention_days integer CHECK (retention_days BETWEEN 1 AND 36500),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);
