-- The rule of 0618 for a GitLab, Bitbucket or Azure DevOps connection that was moved to another host,
-- workspace or organization, and for a GitHub connection on another account: no run reads the former
-- one again, so none could ever replace its last results.

-- As in 0614, except that a repository also leaves when only a pull request of it, or only the GitHub
-- schedule, has a result, and that one that had come back leaves again without one. What leaves is the
-- repository, whichever pull request the result names.
CREATE OR REPLACE FUNCTION connector_targets_gone(workspace text, provider_name text, gone text[])
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    changed text[];
BEGIN
    WITH leaving AS (
        INSERT INTO connector_repositories_left AS known
            (workspace_id, provider, repository_id, left_at)
        SELECT workspace, provider_name, target.id, statement_timestamp()
        FROM (SELECT DISTINCT split_part(given, '#', 1) AS id FROM unnest(gone) given) target
        WHERE EXISTS (
                SELECT 1 FROM live_connector_heads head
                WHERE (head.workspace_id, head.provider) = (workspace, provider_name)
                  AND split_part(head.target_id, '#', 1) = target.id)
           OR (provider_name = 'github' AND EXISTS (
                SELECT 1 FROM github_scheduled_check_runs run
                WHERE run.workspace_id = workspace AND run.repository_id::text = target.id))
           OR EXISTS (
                SELECT 1 FROM connector_repositories_left back
                WHERE (back.workspace_id, back.provider, back.repository_id)
                      = (workspace, provider_name, target.id))
        ON CONFLICT (workspace_id, provider, repository_id) DO UPDATE
            SET left_at = EXCLUDED.left_at, left_by_member_id = NULL,
                returned_at = NULL, dropped_at = NULL
            WHERE known.returned_at IS NOT NULL
        RETURNING known.repository_id
    )
    SELECT array_agg(repository_id) INTO changed FROM leaving;
    -- An open task on one of its failures can be closed without proof, which no run can give.
    INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
    SELECT workspace, waiting.check_id, provider_name, statement_timestamp()
    FROM unnest(changed) AS target(id)
    CROSS JOIN LATERAL connector_repository_task_checks(workspace, provider_name, target.id) waiting
    ON CONFLICT (workspace_id, check_id) DO NOTHING;
END
$$;

-- Only a connection moved to another host, workspace or organization deletes its repositories: one that
-- a listing no longer names stays, because lost access looks the same. All of them leave now, not
-- only one that had been out of scope. A member who selects one again brings it back (0611).
CREATE OR REPLACE FUNCTION note_connector_repository_dropped() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM connector_targets_gone(
        OLD.workspace_id, TG_ARGV[0], ARRAY[to_jsonb(OLD) ->> TG_ARGV[1]]);
    RETURN NULL;
END
$$;

-- The workspace or organization itself, which some tests are recorded on. Nothing reads it while it is
-- gone, so whatever was read since it left counts once the connection is back on it.
CREATE FUNCTION note_code_host_moved() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    former text := to_jsonb(OLD) ->> TG_ARGV[1];
    present text := to_jsonb(NEW) ->> TG_ARGV[1];
BEGIN
    -- The second is what an Azure DevOps project list that could not be read is recorded on.
    PERFORM connector_targets_gone(
        NEW.workspace_id, TG_ARGV[0], ARRAY[former, former || '/projects']);
    PERFORM connector_targets_back(NEW.workspace_id, TG_ARGV[0], ARRAY[present], known.left_at)
    FROM connector_repositories_left known
    WHERE (known.workspace_id, known.provider, known.repository_id)
          = (NEW.workspace_id, TG_ARGV[0], present);
    RETURN NULL;
END
$$;
CREATE TRIGGER bitbucket_connection_moved AFTER UPDATE OF bb_workspace ON bitbucket_connections
    FOR EACH ROW WHEN (OLD.bb_workspace IS DISTINCT FROM NEW.bb_workspace)
    EXECUTE FUNCTION note_code_host_moved('bitbucket', 'bb_workspace');
CREATE TRIGGER azure_devops_connection_moved
    AFTER UPDATE OF organization ON azure_devops_connections
    FOR EACH ROW WHEN (OLD.organization IS DISTINCT FROM NEW.organization)
    EXECUTE FUNCTION note_code_host_moved('azure_devops', 'organization');

-- An Azure DevOps project list that could not be read was recorded on the organization, as other tests
-- are, so nothing could end that one result once the list was read again. It has a target of its own
-- now. The check's own record stays as it was written.
WITH unread AS (
    UPDATE connector_check_records record SET target_id = target_id || '/projects'
    WHERE provider = 'azure_devops' AND rule_id = 'ado-public-projects-approved'
      AND target_id !~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    RETURNING workspace_id, check_id
)
UPDATE live_connector_heads head SET target_id = head.target_id || '/projects'
FROM unread WHERE (head.workspace_id, head.check_id) = (unread.workspace_id, unread.check_id);

-- What was left behind before this update. GitHub's is recorded by the next listing.
SELECT connector_targets_gone(head.workspace_id, 'gitlab', array_agg(DISTINCT head.target_id))
FROM live_connector_heads head JOIN gitlab_connections USING (workspace_id)
WHERE head.provider = 'gitlab' AND head.rule_id NOT LIKE 'custom.%'
  AND NOT EXISTS (
    SELECT 1 FROM gitlab_projects listed
    WHERE (listed.workspace_id, listed.project_id::text) = (head.workspace_id, head.target_id))
GROUP BY head.workspace_id;

SELECT connector_targets_gone(head.workspace_id, 'bitbucket', array_agg(DISTINCT head.target_id))
FROM live_connector_heads head JOIN bitbucket_connections connection USING (workspace_id)
WHERE head.provider = 'bitbucket' AND head.rule_id NOT LIKE 'custom.%'
  AND head.target_id <> connection.bb_workspace
  AND NOT EXISTS (
    SELECT 1 FROM bitbucket_repositories listed
    WHERE (listed.workspace_id, listed.repository_uuid) = (head.workspace_id, head.target_id))
GROUP BY head.workspace_id;

SELECT connector_targets_gone(head.workspace_id, 'azure_devops', array_agg(DISTINCT head.target_id))
FROM live_connector_heads head JOIN azure_devops_connections connection USING (workspace_id)
WHERE head.provider = 'azure_devops' AND head.rule_id NOT LIKE 'custom.%'
  AND head.target_id <> connection.organization
  AND NOT EXISTS (
    SELECT 1 FROM azure_devops_repositories listed
    WHERE (listed.workspace_id, listed.repository_id) = (head.workspace_id, head.target_id))
  AND NOT EXISTS (
    SELECT 1 FROM azure_devops_projects listed
    WHERE (listed.workspace_id, listed.project_id) = (head.workspace_id, head.target_id))
  -- The current organization's unread project list, unless the list was read since.
  AND (head.target_id <> connection.organization || '/projects' OR EXISTS (
    SELECT 1 FROM live_connector_heads read
    WHERE (read.workspace_id, read.provider, read.rule_id)
          = (head.workspace_id, head.provider, head.rule_id)
      AND read.target_id <> head.target_id AND read.checked_at > head.checked_at))
GROUP BY head.workspace_id;
