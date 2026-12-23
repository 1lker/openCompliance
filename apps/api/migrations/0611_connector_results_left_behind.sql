-- Two more ways a result stops speaking for the workspace, in the one rule every reader uses.

-- The server itself records a removal when it confirms that a connector reads another account.
ALTER TABLE connector_settings_removals ALTER COLUMN removed_by_member_id DROP NOT NULL;

-- Since when a member has a repository out of scope, and until when, for its latest such decision.
-- Its results stay readable and count no more, a failure included: no run reads the repository, so
-- none could ever replace it. Back in scope, it counts again from its next run, and a GitHub pull
-- request that did not pass counts at once.
CREATE TABLE connector_repositories_left (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL,
    repository_id text NOT NULL,
    left_at timestamptz NOT NULL,
    left_by_member_id text,
    returned_at timestamptz CHECK (returned_at >= left_at),
    -- Since when the connector reads another account, which ends the wait for this one's next run.
    dropped_at timestamptz CHECK (dropped_at >= returned_at),
    PRIMARY KEY (workspace_id, provider, repository_id)
);

-- The failures of a repository that a task waits for a run to close: a connector check names the
-- repository in its target, and a task the GitHub schedule opened in the run that found it.
CREATE FUNCTION connector_repository_task_checks(
    workspace text, provider_name text, repository text
) RETURNS TABLE (check_id text) LANGUAGE sql STABLE AS $$
    SELECT record.check_id
    FROM connector_check_records record
    JOIN remediation_tasks task
      ON (task.workspace_id, task.failure_check_id) = (record.workspace_id, record.check_id)
    WHERE record.workspace_id = workspace AND record.provider = provider_name
      AND split_part(record.target_id, '#', 1) = repository
      AND task.source_kind IN ('connector_check', 'github_scheduled_check')
    UNION
    SELECT task.failure_check_id
    FROM remediation_tasks task
    JOIN github_scheduled_check_runs run
      ON (run.workspace_id, run.id) = (task.workspace_id, task.failure_run_id)
    WHERE task.workspace_id = workspace AND provider_name = 'github'
      AND run.repository_id::text = repository
      AND task.source_kind IN ('connector_check', 'github_scheduled_check')
$$;

-- Kept by the tables that hold the decisions, whichever code writes them. The arguments are the
-- provider and the column of the repository's ID.
CREATE FUNCTION note_connector_repository_scope() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    source text := TG_ARGV[0];
    repository text := to_jsonb(NEW) ->> TG_ARGV[1];
    was_out boolean := FALSE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        was_out := OLD.decision IS NOT DISTINCT FROM 'out_of_scope';
    END IF;
    IF NEW.decision IS NOT DISTINCT FROM 'out_of_scope' THEN
        IF was_out THEN
            RETURN NULL;
        END IF;
        INSERT INTO connector_repositories_left AS known
            (workspace_id, provider, repository_id, left_at, left_by_member_id)
        VALUES (NEW.workspace_id, source, repository,
                COALESCE(NEW.decided_at, statement_timestamp()), NEW.decided_by_member_id)
        ON CONFLICT (workspace_id, provider, repository_id) DO UPDATE
            SET left_at = EXCLUDED.left_at, left_by_member_id = EXCLUDED.left_by_member_id,
                returned_at = NULL, dropped_at = NULL
            WHERE known.returned_at IS NOT NULL;
        -- An open task on one of its failures can be closed without proof, which no run can give.
        INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
        SELECT NEW.workspace_id, waiting.check_id, source, statement_timestamp()
        FROM connector_repository_task_checks(NEW.workspace_id, source, repository) waiting
        ON CONFLICT (workspace_id, check_id) DO NOTHING;
    ELSIF was_out OR NEW.decision IS NOT DISTINCT FROM 'selected' THEN
        UPDATE connector_repositories_left known
        SET returned_at = COALESCE(known.returned_at,
                                   GREATEST(known.left_at, statement_timestamp())),
            dropped_at = NULL
        WHERE (known.workspace_id, known.provider, known.repository_id)
              = (NEW.workspace_id, source, repository)
          AND (known.returned_at IS NULL OR known.dropped_at IS NOT NULL);
        IF FOUND THEN
            DELETE FROM removed_connector_check_records marker
            USING connector_repository_task_checks(NEW.workspace_id, source, repository) waiting
            WHERE marker.workspace_id = NEW.workspace_id AND marker.provider = source
              AND marker.record IS NULL AND marker.check_id = waiting.check_id;
        END IF;
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER github_repositories_scope AFTER INSERT OR UPDATE OF decision ON github_repositories
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_scope('github', 'repository_id');
CREATE TRIGGER gitlab_projects_scope AFTER INSERT OR UPDATE OF decision ON gitlab_projects
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_scope('gitlab', 'project_id');
CREATE TRIGGER bitbucket_repositories_scope
    AFTER INSERT OR UPDATE OF decision ON bitbucket_repositories
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_scope('bitbucket', 'repository_uuid');
CREATE TRIGGER azure_devops_repositories_scope
    AFTER INSERT OR UPDATE OF decision ON azure_devops_repositories
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_scope('azure_devops', 'repository_id');

-- A connector that now reads another account drops the old account's repositories. No run can read
-- one again, so one that was back in scope waits for none, and its open tasks can be closed without
-- proof. What was read before it came back stays left behind.
CREATE FUNCTION note_connector_repository_dropped() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE connector_repositories_left known
    SET dropped_at = GREATEST(known.returned_at, statement_timestamp())
    WHERE (known.workspace_id, known.provider, known.repository_id)
          = (OLD.workspace_id, TG_ARGV[0], to_jsonb(OLD) ->> TG_ARGV[1])
      AND known.returned_at IS NOT NULL AND known.dropped_at IS NULL;
    IF FOUND THEN
        INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
        SELECT OLD.workspace_id, waiting.check_id, TG_ARGV[0], statement_timestamp()
        FROM connector_repository_task_checks(
            OLD.workspace_id, TG_ARGV[0], to_jsonb(OLD) ->> TG_ARGV[1]
        ) waiting
        ON CONFLICT (workspace_id, check_id) DO NOTHING;
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER gitlab_projects_dropped AFTER DELETE ON gitlab_projects
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_dropped('gitlab', 'project_id');
CREATE TRIGGER bitbucket_repositories_dropped AFTER DELETE ON bitbucket_repositories
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_dropped('bitbucket', 'repository_uuid');
CREATE TRIGGER azure_devops_repositories_dropped AFTER DELETE ON azure_devops_repositories
    FOR EACH ROW EXECUTE FUNCTION note_connector_repository_dropped('azure_devops', 'repository_id');

-- The repositories that are out of scope today, by the latest decision on each: one reached through
-- two GitHub installations has a decision for each.
INSERT INTO connector_repositories_left
    (workspace_id, provider, repository_id, left_at, left_by_member_id)
SELECT workspace_id, provider, repository_id, COALESCE(decided_at, statement_timestamp()),
       decided_by_member_id
FROM (
    SELECT DISTINCT ON (workspace_id, provider, repository_id) *
    FROM (
        SELECT workspace_id, 'github' AS provider, repository_id::text, decision, decided_at,
               decided_by_member_id
        FROM github_repositories
        UNION ALL
        SELECT workspace_id, 'gitlab', project_id::text, decision, decided_at, decided_by_member_id
        FROM gitlab_projects
        UNION ALL
        SELECT workspace_id, 'bitbucket', repository_uuid, decision, decided_at,
               decided_by_member_id
        FROM bitbucket_repositories
        UNION ALL
        SELECT workspace_id, 'azure_devops', repository_id, decision, decided_at,
               decided_by_member_id
        FROM azure_devops_repositories
    ) decided
    WHERE decision IS NOT NULL
    ORDER BY workspace_id, provider, repository_id, decided_at DESC NULLS LAST
) latest
WHERE decision = 'out_of_scope';

INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
SELECT known.workspace_id, waiting.check_id, known.provider, known.left_at
FROM connector_repositories_left known
CROSS JOIN LATERAL connector_repository_task_checks(
    known.workspace_id, known.provider, known.repository_id
) waiting
ON CONFLICT (workspace_id, check_id) DO NOTHING;

-- Whether, at a moment, a result read from a repository is one the repository left behind. While the
-- repository is out of scope that is every result. Once it is back, it is what was read before,
-- except a GitHub pull request that did not pass: it is a target of its own (the repository's ID, a
-- mark and its number), which no later run replaces. The other code hosts record one result for the
-- whole repository, which the next run replaces.
CREATE FUNCTION connector_repository_left(
    workspace text, provider_name text, target text, result text, read_at timestamptz,
    at_time timestamptz
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_repositories_left known
        WHERE known.workspace_id = workspace AND known.provider = provider_name
          AND known.repository_id = split_part(target, '#', 1)
          AND known.left_at <= at_time
          AND (known.returned_at IS NULL OR known.returned_at > at_time
               OR (read_at <= known.returned_at
                   AND NOT (provider_name = 'github' AND position('#' IN target) > 0
                            AND result IN ('failed', 'insufficient_evidence'))))
    )
$$;

-- When a test last read a repository is asked for every result once a repository was back in scope.
CREATE INDEX live_connector_heads_repository ON live_connector_heads
    (workspace_id, provider, rule_id, split_part(target_id, '#', 1), checked_at);
CREATE INDEX github_scheduled_check_runs_repository ON github_scheduled_check_runs
    (workspace_id, (repository_id::text), recorded_at);

-- Whether a repository is back in scope that this test read before and has not read since, so the
-- test's passes on the other repositories do not speak for it. The approval test has read a
-- repository when its schedule has: one pull request says nothing about the others. With a target,
-- whether that is so of the target's repository.
CREATE FUNCTION connector_repository_unread(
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
            SELECT max(head.checked_at) AS read_at FROM live_connector_heads head
            WHERE (head.workspace_id, head.provider, head.rule_id) = (workspace, provider_name, rule)
              AND split_part(head.target_id, '#', 1) = known.repository_id
        ) recorded
        WHERE known.workspace_id = workspace AND known.provider = provider_name
          AND known.returned_at IS NOT NULL AND known.dropped_at IS NULL
          AND (target IS NULL OR known.repository_id = split_part(target, '#', 1))
          AND COALESCE(scheduled.read_at, recorded.read_at) <= known.returned_at
    )
$$;

-- The rule of 0593, now with what the result was read from. The function without it goes, so no
-- reader can leave the target out.
DROP FUNCTION connector_result_counts(text, text, text, timestamptz, timestamptz, integer);
CREATE FUNCTION connector_result_counts(
    workspace text, provider_name text, target text, result text, read_at timestamptz,
    at_time timestamptz, max_days integer
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT (result IN ('failed', 'insufficient_evidence')
            OR (read_at >= at_time - make_interval(days => max_days)
                AND NOT connector_source_gone(workspace, provider_name, read_at, at_time)))
        AND NOT connector_repository_left(
            workspace, provider_name, target, result, read_at, at_time)
$$;
