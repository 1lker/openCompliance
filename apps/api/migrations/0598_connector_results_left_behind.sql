-- Two more ways a pass stops speaking for the workspace, in the one rule every reader uses.

-- The server itself records a removal when it confirms that a connector reads another account.
ALTER TABLE connector_settings_removals ALTER COLUMN removed_by_member_id DROP NOT NULL;

-- One lookup per result, also with thousands of pull requests.
CREATE INDEX github_repositories_out_of_scope
    ON github_repositories (workspace_id, (repository_id::text)) WHERE decision = 'out_of_scope';

-- Whether a member had taken the repository a result was read from out of scope at a moment. A
-- pull request's target is its repository's ID, a mark and its number.
CREATE FUNCTION connector_repository_left(
    workspace text, provider_name text, target text, at_time timestamptz
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT CASE provider_name
        WHEN 'github' THEN EXISTS (
            SELECT 1 FROM github_repositories repository
            WHERE repository.workspace_id = workspace
              AND repository.repository_id::text = split_part(target, '#', 1)
              AND repository.decision = 'out_of_scope' AND repository.decided_at <= at_time
        )
        WHEN 'gitlab' THEN EXISTS (
            SELECT 1 FROM gitlab_projects project
            WHERE project.workspace_id = workspace AND project.project_id::text = target
              AND project.decision = 'out_of_scope' AND project.decided_at <= at_time
        )
        WHEN 'bitbucket' THEN EXISTS (
            SELECT 1 FROM bitbucket_repositories repository
            WHERE repository.workspace_id = workspace AND repository.repository_uuid = target
              AND repository.decision = 'out_of_scope' AND repository.decided_at <= at_time
        )
        WHEN 'azure_devops' THEN EXISTS (
            SELECT 1 FROM azure_devops_repositories repository
            WHERE repository.workspace_id = workspace AND repository.repository_id = target
              AND repository.decision = 'out_of_scope' AND repository.decided_at <= at_time
        )
        ELSE FALSE
    END
$$;

-- The rule of 0593, now with what the result was read from. The function without it goes, so no
-- reader can leave the target out.
DROP FUNCTION connector_result_counts(text, text, text, timestamptz, timestamptz, integer);
CREATE FUNCTION connector_result_counts(
    workspace text, provider_name text, target text, result text, read_at timestamptz,
    at_time timestamptz, max_days integer
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT result IN ('failed', 'insufficient_evidence')
        OR (read_at >= at_time - make_interval(days => max_days)
            AND NOT connector_source_gone(workspace, provider_name, read_at, at_time)
            AND NOT connector_repository_left(workspace, provider_name, target, at_time))
$$;
