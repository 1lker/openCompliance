-- A test that passed on one repository says nothing about another selected one it never read. AWS
-- accounts (0592) and repositories back in scope (0611) already hold such a test back; this adds
-- the selected repository that has no result yet.

-- What a workspace chose to have read, and since when. Of the GitHub installations a workspace has
-- used, only the one it listed or decided on last is read.
CREATE FUNCTION connector_chosen_targets(workspace text, provider_name text)
RETURNS TABLE (target_id text, target_name text, since timestamptz) LANGUAGE sql STABLE AS $$
    SELECT known.repository_id::text, known.full_name, COALESCE(known.decided_at, known.observed_at)
    FROM github_repositories known
    WHERE provider_name = 'github' AND known.workspace_id = workspace AND known.decision = 'selected'
      AND known.installation_id = (
          SELECT latest.installation_id FROM github_repositories latest
          WHERE latest.workspace_id = workspace
          ORDER BY GREATEST(latest.observed_at, latest.decided_at) DESC NULLS LAST
          LIMIT 1)
    UNION ALL
    SELECT project_id::text, path_with_namespace, COALESCE(decided_at, last_seen_at)
    FROM gitlab_projects
    WHERE provider_name = 'gitlab' AND workspace_id = workspace AND decision = 'selected'
    UNION ALL
    SELECT repository_uuid, full_name, COALESCE(decided_at, last_seen_at)
    FROM bitbucket_repositories
    WHERE provider_name = 'bitbucket' AND workspace_id = workspace AND decision = 'selected'
    UNION ALL
    SELECT repository_id, project_name || '/' || name, COALESCE(decided_at, last_seen_at)
    FROM azure_devops_repositories
    WHERE provider_name = 'azure_devops' AND workspace_id = workspace AND decision = 'selected'
$$;

-- Every target the workspace has ever listed, chosen or not. After a new GitHub installation the
-- results of a repository nobody decided on again still count for a while.
CREATE FUNCTION connector_known_targets(workspace text, provider_name text)
RETURNS TABLE (target_id text) LANGUAGE sql STABLE AS $$
    SELECT DISTINCT repository_id::text FROM github_repositories
    WHERE provider_name = 'github' AND workspace_id = workspace
    UNION ALL
    SELECT project_id::text FROM gitlab_projects
    WHERE provider_name = 'gitlab' AND workspace_id = workspace
    UNION ALL
    SELECT repository_uuid FROM bitbucket_repositories
    WHERE provider_name = 'bitbucket' AND workspace_id = workspace
    UNION ALL
    SELECT repository_id FROM azure_devops_repositories
    WHERE provider_name = 'azure_devops' AND workspace_id = workspace
$$;

-- The chosen targets a test has no result of, while it has read another one: a run that is not cut
-- short records every test of every chosen target, also what it could not read, so none means that
-- no run has come to it. A test that reads something else, such as the organization, has read none
-- of them and misses none. The approval test has read a repository when its schedule has.
CREATE FUNCTION connector_targets_never_read(workspace text, provider_name text, rule text)
RETURNS TABLE (target_id text, target_name text, since timestamptz) LANGUAGE sql STABLE AS $$
    WITH read_ones AS MATERIALIZED (
        SELECT run.repository_id::text AS target_id FROM github_scheduled_check_runs run
        WHERE provider_name = 'github' AND rule = 'github.change-approval'
          AND run.workspace_id = workspace
        UNION
        SELECT split_part(head.target_id, '#', 1) FROM live_connector_heads head
        WHERE NOT (provider_name = 'github' AND rule = 'github.change-approval')
          AND (head.workspace_id, head.provider, head.rule_id) = (workspace, provider_name, rule)
    )
    SELECT chosen.target_id, chosen.target_name, chosen.since
    FROM connector_chosen_targets(workspace, provider_name) chosen
    WHERE chosen.target_id NOT IN (SELECT read_ones.target_id FROM read_ones)
      AND EXISTS (SELECT 1 FROM connector_known_targets(workspace, provider_name) known
                  JOIN read_ones USING (target_id))
$$;
