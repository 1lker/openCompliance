-- The rule of 0617 for a cloud connector: a test that passed on one Azure subscription or Google Cloud
-- project says nothing about another one the connector is to read and never has. Every run records
-- every test for every subscription or project it reads, also what it could not read, so a test
-- without a result on one of them has not come to it yet.

-- What a cloud connector is to read, and since when: the settings name it, or a walk of the Google
-- Cloud organization found it. The server fills it with every run, and when it starts from settings that
-- name the targets. Each time it was to be read has a row of its own, so that a past day keeps what it
-- said of one no run had read. `removed_at` is the time of the first settings or walk that no longer name it, `absent_at` of the
-- newest.
CREATE TABLE connector_read_targets (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL CHECK (provider IN ('azure', 'google_cloud')),
    target_id text NOT NULL,
    since timestamptz NOT NULL,
    removed_at timestamptz CHECK (removed_at >= since),
    absent_at timestamptz CHECK (absent_at >= removed_at),
    PRIMARY KEY (workspace_id, provider, target_id, since),
    CHECK ((removed_at IS NULL) = (absent_at IS NULL))
);

CREATE UNIQUE INDEX connector_read_targets_current
    ON connector_read_targets (workspace_id, provider, target_id) WHERE removed_at IS NULL;

-- A run or the settings of `read_from` name these targets, without a word on any other. One that
-- left after `read_from` stays gone: whatever began before then does not know of it.
CREATE FUNCTION note_connector_targets_read(
    workspace text, provider_name text, targets text[], read_from timestamptz
) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    PERFORM connector_targets_back(workspace, provider_name, targets, read_from);
    IF provider_name NOT IN ('azure', 'google_cloud') THEN
        RETURN;
    END IF;
    INSERT INTO connector_read_targets (workspace_id, provider, target_id, since)
    SELECT DISTINCT workspace, provider_name, named.id, read_from
    FROM unnest(targets) AS named(id)
    WHERE NOT EXISTS (
        SELECT 1 FROM connector_repositories_left known
        WHERE (known.workspace_id, known.provider, known.repository_id)
              = (workspace, provider_name, named.id)
          AND known.returned_at IS NULL)
      AND NOT EXISTS (
        SELECT 1 FROM connector_read_targets known
        WHERE (known.workspace_id, known.provider, known.target_id)
              = (workspace, provider_name, named.id)
          AND (known.removed_at IS NULL OR known.absent_at > read_from))
    ORDER BY named.id
    ON CONFLICT DO NOTHING;
END
$$;

-- As in 0618, and it keeps what a cloud connector is to read. One that was added after `read_from`
-- stays, as one that came back after it does.
CREATE OR REPLACE FUNCTION note_connector_targets(
    workspace text, provider_name text, targets text[], read_from timestamptz
) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    -- A connector that reads nothing has not said what is gone.
    IF cardinality(targets) = 0 THEN
        RETURN;
    END IF;
    PERFORM connector_targets_gone(workspace, provider_name, ARRAY(
        SELECT DISTINCT head.target_id FROM live_connector_heads head
        WHERE (head.workspace_id, head.provider) = (workspace, provider_name)
          AND NOT head.target_id = ANY(targets) AND head.target_id NOT LIKE 'prowler:%'
          AND head.rule_id NOT LIKE 'custom.%'
          AND NOT EXISTS (
               SELECT 1 FROM connector_repositories_left known
               WHERE (known.workspace_id, known.provider, known.repository_id)
                     = (workspace, provider_name, head.target_id)
                 AND known.returned_at > read_from)
    ));
    UPDATE connector_read_targets known
    SET removed_at = COALESCE(known.removed_at, read_from),
        absent_at = GREATEST(known.absent_at, known.removed_at, read_from)
    WHERE (known.workspace_id, known.provider) = (workspace, provider_name)
      AND NOT known.target_id = ANY(targets) AND known.since <= read_from;
    PERFORM note_connector_targets_read(workspace, provider_name, targets, read_from);
END
$$;

-- As in 0617, with the cloud connectors. Their targets have no name here: the settings give an ID
-- only, and whoever shows one takes the name its newest result gave it.
CREATE OR REPLACE FUNCTION connector_chosen_targets(workspace text, provider_name text)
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
    UNION ALL
    SELECT known.target_id, NULL, known.since
    FROM connector_read_targets known
    WHERE known.provider = provider_name AND known.workspace_id = workspace
      AND known.removed_at IS NULL
$$;

CREATE OR REPLACE FUNCTION connector_known_targets(workspace text, provider_name text)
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
    UNION ALL
    SELECT known.target_id FROM connector_read_targets known
    WHERE known.provider = provider_name AND known.workspace_id = workspace
      AND known.removed_at IS NULL
$$;

-- What the connectors read before this update, so that the first run after it, which may find only
-- some of an organization's projects, is compared with all of them.
INSERT INTO connector_read_targets (workspace_id, provider, target_id, since)
SELECT head.workspace_id, head.provider, head.target_id, min(head.checked_at)
FROM live_connector_heads head
WHERE head.provider IN ('azure', 'google_cloud') AND head.target_id NOT LIKE 'prowler:%'
  AND head.rule_id NOT LIKE 'custom.%'
  AND NOT EXISTS (
      SELECT 1 FROM connector_repositories_left known
      WHERE (known.workspace_id, known.provider, known.repository_id)
            = (head.workspace_id, head.provider, head.target_id)
        AND known.returned_at IS NULL)
GROUP BY head.workspace_id, head.provider, head.target_id;
