-- As in 0611, except for the results of a GitHub organization. A test of a repository that is back
-- in scope waits for the repository's next run. A former organization can have had that repository's
-- number: its tests are read of another organization now, and no run reads this one again, so they
-- would have waited for ever.
CREATE OR REPLACE FUNCTION connector_repository_unread(
    workspace text, provider_name text, rule text, target text
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_repositories_left known
        CROSS JOIN LATERAL (
            SELECT max(run.recorded_at) AS read_at FROM github_scheduled_check_runs run
            WHERE provider_name = 'github' AND rule = 'github.change-approval'
              AND run.workspace_id = workspace AND run.repository_id::text = known.repository_id
        ) scheduled
        CROSS JOIN LATERAL (
            -- Not max(): beside NOT EXISTS it reads every result, this only the index's last ones.
            SELECT (
                SELECT head.checked_at FROM live_connector_heads head
                WHERE (head.workspace_id, head.provider, head.rule_id) = (workspace, provider_name, rule)
                  AND split_part(head.target_id, '#', 1) = known.repository_id
                  AND NOT EXISTS (
                      SELECT 1 FROM github_organization_reads organization
                      WHERE (organization.workspace_id, organization.check_id)
                            = (head.workspace_id, head.check_id))
                ORDER BY head.checked_at DESC LIMIT 1
            ) AS read_at
        ) recorded
        WHERE known.workspace_id = workspace AND known.provider = provider_name
          AND known.returned_at IS NOT NULL AND known.dropped_at IS NULL
          AND (target IS NULL OR known.repository_id = split_part(target, '#', 1))
          AND COALESCE(scheduled.read_at, recorded.read_at) <= known.returned_at
    )
$$;
