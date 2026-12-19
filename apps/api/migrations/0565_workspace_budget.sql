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
-- A shared object is billed once in each workspace that retains it.
CREATE VIEW workspace_usage_counts AS
SELECT l.workspace_id,
    (SELECT count(*) FROM workspace_members WHERE workspace_id=l.workspace_id) AS active_members,
    (SELECT count(*) FROM (
        SELECT provider FROM connector_inventory WHERE workspace_id=l.workspace_id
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
    )) AS connected_connectors,
    (SELECT coalesce(sum(size_bytes),0)::bigint FROM (
        SELECT content_digest, size_bytes FROM evidence_document_versions
            WHERE workspace_id=l.workspace_id AND tombstoned_at IS NULL
        UNION SELECT redacted_content_digest, redacted_size_bytes FROM evidence_redactions
            WHERE workspace_id=l.workspace_id AND tombstoned_at IS NULL
        UNION SELECT content_digest, size_bytes FROM external_finding_report_files WHERE workspace_id=l.workspace_id
        UNION SELECT content_digest, size_bytes FROM training_material_files WHERE workspace_id=l.workspace_id
        UNION SELECT content_digest, size_bytes FROM record_comment_files WHERE workspace_id=l.workspace_id
    ) files) AS stored_evidence_bytes
FROM workspace_lifecycle l
WHERE l.workspace_id NOT IN ('demo','approval-example')
  AND (l.workspace_id <> 'default' OR EXISTS(SELECT FROM workspace_members m WHERE m.workspace_id=l.workspace_id));
