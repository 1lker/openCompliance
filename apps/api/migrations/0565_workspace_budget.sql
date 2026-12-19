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

-- Read counts from connection records, independently of collection or check results.
CREATE VIEW workspace_usage_counts AS
SELECT l.workspace_id,
    (SELECT count(*) FROM workspace_members WHERE workspace_id=l.workspace_id) AS active_members,
    (SELECT count(*) FROM (
        SELECT provider FROM connector_inventory WHERE workspace_id=l.workspace_id
        UNION SELECT 'email_domain' FROM email_domains WHERE workspace_id=l.workspace_id
        -- Match people_joins::store::has_workspace_activity, including the roster fence.
        UNION SELECT 'people_joins' FROM hr_rosters r
            LEFT JOIN connector_inventory i ON i.workspace_id=r.workspace_id AND i.provider=r.provider
            WHERE r.workspace_id=l.workspace_id AND i.disconnected_at IS NULL
              AND r.connection_generation=coalesce(i.connection_generation,0)
        UNION SELECT 'people_joins' FROM people_joins_screening_imports WHERE workspace_id=l.workspace_id
        UNION SELECT 'people_joins' FROM people_joins_training_imports WHERE workspace_id=l.workspace_id
        UNION SELECT 'people_joins' FROM people_joins_runs WHERE workspace_id=l.workspace_id
        UNION SELECT 'google_workspace' FROM google_workspace_grants WHERE workspace_id=l.workspace_id
        UNION SELECT 'slack' FROM slack_connections WHERE workspace_id=l.workspace_id
        UNION SELECT 'jumpcloud' FROM jumpcloud_connections WHERE workspace_id=l.workspace_id
        UNION SELECT 'heroku' FROM heroku_connections WHERE workspace_id=l.workspace_id
        UNION SELECT 'render' FROM render_connections WHERE workspace_id=l.workspace_id
        UNION SELECT 'digitalocean' FROM digitalocean_connections WHERE workspace_id=l.workspace_id
        UNION SELECT 'mongodb_atlas' FROM mongodb_atlas_connections WHERE workspace_id=l.workspace_id
        UNION SELECT 'azure_devops' FROM azure_devops_connections WHERE workspace_id=l.workspace_id AND disconnected_at IS NULL
        UNION SELECT 'bitbucket' FROM bitbucket_connections WHERE workspace_id=l.workspace_id AND disconnected_at IS NULL
        UNION SELECT 'gitlab' FROM gitlab_connections WHERE workspace_id=l.workspace_id AND disconnected_at IS NULL
    ) providers WHERE NOT EXISTS (
        SELECT FROM connector_inventory i WHERE i.workspace_id=l.workspace_id
            AND i.provider=providers.provider AND i.disconnected_at IS NOT NULL
    )) AS connected_connectors
FROM workspace_lifecycle l
WHERE l.workspace_id NOT IN ('demo','approval-example')
  AND (l.workspace_id <> 'default' OR EXISTS(SELECT FROM workspace_members m WHERE m.workspace_id=l.workspace_id));
