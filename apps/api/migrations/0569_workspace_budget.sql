ALTER TABLE workspace_lifecycle ADD COLUMN requests_per_minute integer CHECK (requests_per_minute > 0);

CREATE TABLE workspace_request_windows (
    workspace_id text PRIMARY KEY REFERENCES workspaces(id),
    started_at timestamptz NOT NULL,
    requests bigint NOT NULL CHECK (requests > 0)
);

CREATE TABLE workspace_daily_usage (
    workspace_id text NOT NULL REFERENCES workspaces(id),
    day date NOT NULL,
    api_requests bigint NOT NULL DEFAULT 0,
    active_members bigint,
    connected_connectors bigint,
    stored_evidence_bytes bigint,
    PRIMARY KEY (workspace_id, day)
);

CREATE VIEW workspace_usage_counts AS
SELECT l.workspace_id,
    (SELECT count(*) FROM workspace_members WHERE workspace_id=l.workspace_id) AS active_members
FROM workspace_lifecycle l
WHERE l.workspace_id NOT IN ('demo','approval-example')
  AND (l.workspace_id <> 'default' OR EXISTS(SELECT FROM workspace_members m WHERE m.workspace_id=l.workspace_id));
