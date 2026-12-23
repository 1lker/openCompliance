-- The rule of 0617 for a cloud connector: a test that passed on one Azure subscription or Google Cloud
-- project says nothing about another one the connector is to read and never has. Every run records
-- every test for every subscription or project it reads, also what it could not read, so a test
-- without a result on one of them has not come to it yet.

-- What a cloud connector is to read, and since when: the settings name it, or a walk of the Google
-- Cloud organization found it. The server fills it when it starts and with every run.
CREATE TABLE connector_read_targets (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL CHECK (provider IN ('azure', 'google_cloud')),
    target_id text NOT NULL,
    since timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, provider, target_id)
);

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
    ORDER BY named.id
    ON CONFLICT (workspace_id, provider, target_id) DO NOTHING;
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
    DELETE FROM connector_read_targets known
    WHERE (known.workspace_id, known.provider) = (workspace, provider_name)
      AND NOT known.target_id = ANY(targets) AND known.since <= read_from;
    PERFORM note_connector_targets_read(workspace, provider_name, targets, read_from);
END
$$;

-- As in 0617, with the cloud connectors. Their targets have no name here: the settings give an ID only.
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
$$;

-- As in 0617. A target without a name takes the one its newest result of any test gave it, else its ID.
CREATE OR REPLACE FUNCTION connector_targets_never_read(workspace text, provider_name text, rule text)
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
    SELECT chosen.target_id, COALESCE(chosen.target_name, (
               SELECT record.target_name FROM live_connector_heads head
               JOIN connector_check_records record USING (workspace_id, check_id)
               WHERE (head.workspace_id, head.provider, head.target_id)
                     = (workspace, provider_name, chosen.target_id)
               ORDER BY head.checked_at DESC LIMIT 1), chosen.target_id), chosen.since
    FROM connector_chosen_targets(workspace, provider_name) chosen
    WHERE chosen.target_id NOT IN (SELECT read_ones.target_id FROM read_ones)
      AND EXISTS (SELECT 1 FROM connector_known_targets(workspace, provider_name) known
                  JOIN read_ones USING (target_id))
$$;
