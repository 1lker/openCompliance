-- Two more ways a result stops speaking for the workspace, in the one rule every reader uses.

-- The server itself records a removal when it confirms that a connector reads another account.
ALTER TABLE connector_settings_removals ALTER COLUMN removed_by_member_id DROP NOT NULL;

-- Since when a member has a repository out of scope, and until when, for its latest such decision.
-- Its results stay readable and count no more, a failure included: no run reads the repository, so
-- none could ever replace it. Back in scope, it counts again from its next run.
CREATE TABLE connector_repositories_left (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL,
    repository_id text NOT NULL,
    left_at timestamptz NOT NULL,
    left_by_member_id text,
    returned_at timestamptz CHECK (returned_at >= left_at),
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
                returned_at = NULL
            WHERE known.returned_at IS NOT NULL;
        -- An open task on one of its failures can be closed without proof, which no run can give.
        INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
        SELECT NEW.workspace_id, waiting.check_id, source, statement_timestamp()
        FROM connector_repository_task_checks(NEW.workspace_id, source, repository) waiting
        ON CONFLICT (workspace_id, check_id) DO NOTHING;
    ELSIF was_out OR NEW.decision IS NOT DISTINCT FROM 'selected' THEN
        UPDATE connector_repositories_left known
        SET returned_at = GREATEST(known.left_at, statement_timestamp())
        WHERE (known.workspace_id, known.provider, known.repository_id)
              = (NEW.workspace_id, source, repository)
          AND known.returned_at IS NULL;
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

-- The repositories that are out of scope today. One reached through a second GitHub installation
-- that selected it is in scope.
INSERT INTO connector_repositories_left
    (workspace_id, provider, repository_id, left_at, left_by_member_id)
SELECT DISTINCT ON (workspace_id, provider, repository_id)
       workspace_id, provider, repository_id, COALESCE(decided_at, statement_timestamp()),
       decided_by_member_id
FROM (
    SELECT workspace_id, 'github' AS provider, repository_id::text, decision, decided_at,
           decided_by_member_id
    FROM github_repositories repository
    WHERE NOT EXISTS (
        SELECT 1 FROM github_repositories other
        WHERE (other.workspace_id, other.repository_id)
              = (repository.workspace_id, repository.repository_id)
          AND other.decision = 'selected'
    )
    UNION ALL
    SELECT workspace_id, 'gitlab', project_id::text, decision, decided_at, decided_by_member_id
    FROM gitlab_projects
    UNION ALL
    SELECT workspace_id, 'bitbucket', repository_uuid, decision, decided_at, decided_by_member_id
    FROM bitbucket_repositories
    UNION ALL
    SELECT workspace_id, 'azure_devops', repository_id, decision, decided_at, decided_by_member_id
    FROM azure_devops_repositories
) known
WHERE decision = 'out_of_scope'
ORDER BY workspace_id, provider, repository_id, decided_at;

INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
SELECT known.workspace_id, waiting.check_id, known.provider, known.left_at
FROM connector_repositories_left known
CROSS JOIN LATERAL connector_repository_task_checks(
    known.workspace_id, known.provider, known.repository_id
) waiting
ON CONFLICT (workspace_id, check_id) DO NOTHING;

-- Whether, at a moment, a result read from a repository is one the repository left behind. A pull
-- request's target is its repository's ID, a mark and its number.
CREATE FUNCTION connector_repository_left(
    workspace text, provider_name text, target text, read_at timestamptz, at_time timestamptz
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_repositories_left known
        WHERE known.workspace_id = workspace AND known.provider = provider_name
          AND known.repository_id = split_part(target, '#', 1)
          AND known.left_at <= at_time
          AND (known.returned_at IS NULL OR read_at <= known.returned_at)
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
        AND NOT connector_repository_left(workspace, provider_name, target, read_at, at_time)
$$;
