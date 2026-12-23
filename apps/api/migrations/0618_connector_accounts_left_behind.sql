-- The rule of 0614 for three more sources that no run can read again: an email domain a member
-- removed, a project of an Azure DevOps organization the connection left, and the account a
-- connector read before it was moved to another one.

-- As in 0614, except that a result's time no longer keeps its target: it is the server's clock, which
-- can run ahead of the database's. A custom test's results name the workspace's list of assets, which
-- is no target of the connector's own, so they stay.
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
    PERFORM connector_targets_back(workspace, provider_name, targets, read_from);
END
$$;

-- The same at the end of a run that began at `read_from` and read all of `targets`. When a run that
-- began later read another one, the settings changed under this run, so it says nothing. What the run
-- ends has left since the run began, by the clock that times the runs: the next run on it then began
-- later, however the server's clock and the database's differ.
CREATE FUNCTION note_connector_run_targets(
    workspace text, provider_name text, targets text[], read_from timestamptz
) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM live_connector_heads head
        JOIN connector_check_records later USING (workspace_id, check_id)
        WHERE (head.workspace_id, head.provider) = (workspace, provider_name)
          AND NOT head.target_id = ANY(targets) AND head.target_id NOT LIKE 'prowler:%'
          AND head.rule_id NOT LIKE 'custom.%'
          AND (later.record #>> '{run,startedAt}')::timestamptz > read_from
    ) THEN
        RETURN;
    END IF;
    PERFORM note_connector_targets(workspace, provider_name, targets, read_from);
    UPDATE connector_repositories_left known
    SET left_at = LEAST(read_from, known.left_at)
    WHERE (known.workspace_id, known.provider) = (workspace, provider_name)
      AND known.returned_at IS NULL AND known.left_at = statement_timestamp()
      AND NOT known.repository_id = ANY(targets);
END
$$;

-- Kept by the table of the email domains, whichever code changes it. Nothing reads a domain while it is
-- gone, so whatever was read since it left counts once it is listed again.
CREATE FUNCTION note_email_domain_listed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM connector_targets_gone(OLD.workspace_id, 'email_domain', ARRAY[OLD.name]);
    ELSE
        PERFORM connector_targets_back(
            NEW.workspace_id, 'email_domain', ARRAY[NEW.name], known.left_at)
        FROM connector_repositories_left known
        WHERE (known.workspace_id, known.provider, known.repository_id)
              = (NEW.workspace_id, 'email_domain', NEW.name);
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER email_domains_listed AFTER INSERT OR DELETE ON email_domains
    FOR EACH ROW EXECUTE FUNCTION note_email_domain_listed();

-- And by the table of the Azure DevOps projects, which a connection to another organization empties.
-- A project that a listing only no longer names stays: Azure DevOps leaves out a project the
-- credential lost access to just as one that was deleted. Nothing reads a project while it is gone,
-- so whatever was read since it left counts once it is listed again: the run that lists it read it a
-- moment before.
CREATE FUNCTION note_azure_devops_project_listed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM connector_targets_gone(OLD.workspace_id, 'azure_devops', ARRAY[OLD.project_id]);
    ELSE
        PERFORM connector_targets_back(
            NEW.workspace_id, 'azure_devops', ARRAY[NEW.project_id], known.left_at)
        FROM connector_repositories_left known
        WHERE (known.workspace_id, known.provider, known.repository_id)
              = (NEW.workspace_id, 'azure_devops', NEW.project_id);
    END IF;
    RETURN NULL;
END
$$;
CREATE TRIGGER azure_devops_projects_listed AFTER INSERT OR DELETE ON azure_devops_projects
    FOR EACH ROW EXECUTE FUNCTION note_azure_devops_project_listed();

-- The email domains that are gone today. A connector on another account records that with its next run.
SELECT connector_targets_gone(workspace_id, 'email_domain', array_agg(DISTINCT target_id))
FROM live_connector_heads head
WHERE provider = 'email_domain' AND NOT EXISTS (
    SELECT 1 FROM email_domains listed
    WHERE (listed.workspace_id, listed.name) = (head.workspace_id, head.target_id))
GROUP BY workspace_id;

-- The projects of an organization the connection has left. When projects can't be listed the test is
-- recorded on the organization instead, whose name is no project ID.
SELECT connector_targets_gone(workspace_id, 'azure_devops', array_agg(DISTINCT target_id))
FROM live_connector_heads head
WHERE provider = 'azure_devops' AND rule_id = 'ado-public-projects-approved'
  AND target_id ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
  AND NOT EXISTS (
    SELECT 1 FROM azure_devops_projects listed
    WHERE (listed.workspace_id, listed.project_id) = (head.workspace_id, head.target_id))
GROUP BY workspace_id;
