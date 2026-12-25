-- Disconnect deleted the copy of a key that the connection of these connectors keeps, and left the
-- settings an administrator had typed to connect it, the key among them. It deletes both now. This
-- deletes what earlier disconnects left, unless someone has saved the settings again since.
WITH saved AS (
    SELECT provider, workspace_id, max(updated_at) AS saved_at,
           -- The installation's own settings name the workspace they connect, unless the server's
           -- environment does.
           coalesce(workspace_id, max(value) FILTER (
               WHERE setting = 'OPEN_COMPLIANCE_' || upper(provider) || '_WORKSPACE'
           )) AS connects
    FROM connector_settings
    WHERE provider IN ('azure_devops', 'bitbucket', 'digitalocean', 'gitlab', 'jumpcloud',
                       'mongodb_atlas', 'render')
    GROUP BY provider, workspace_id
), disconnected AS (
    SELECT saved.provider, saved.workspace_id
    FROM saved
    JOIN connector_inventory inventory
      ON inventory.provider = saved.provider
     AND inventory.workspace_id = coalesce(saved.connects, inventory.workspace_id)
    GROUP BY saved.provider, saved.workspace_id
    HAVING bool_and(coalesce(inventory.disconnected_at >= saved.saved_at, false))
)
DELETE FROM connector_settings setting
USING disconnected
WHERE setting.provider = disconnected.provider
  AND setting.workspace_id IS NOT DISTINCT FROM disconnected.workspace_id;
