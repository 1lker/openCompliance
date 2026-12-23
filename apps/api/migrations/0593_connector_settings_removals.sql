-- Whether a connector's recorded result counts now is decided in one place, for every screen, total
-- and export: connector_result_counts.

-- When a member removed the settings a connector needs, and since when it has them again. A
-- connector that was disconnected or turned off gets a row when it is connected or turned on
-- again. Nothing read before that counts as a pass: nothing can confirm it, and the connection may
-- now read another account.
CREATE TABLE connector_settings_removals (
    workspace_id text NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    provider text NOT NULL,
    removed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    removed_by_member_id text NOT NULL,
    restored_at timestamptz CHECK (restored_at >= removed_at),
    PRIMARY KEY (workspace_id, provider, removed_at)
);

-- Since when a member has had the provider stopped: disconnected, turned off or without the
-- settings it needs. Null while none of them holds; a source that only fails is not stopped.
CREATE FUNCTION connector_stopped_at(workspace text, provider_name text)
RETURNS timestamptz LANGUAGE sql STABLE AS $$
    SELECT LEAST(
        connector_disconnected_at(workspace, provider_name),
        (SELECT min(off.updated_at) FROM connector_switches off
         WHERE off.provider = provider_name
           AND (off.workspace_id IS NULL OR off.workspace_id = workspace)),
        (SELECT min(removal.removed_at) FROM connector_settings_removals removal
         WHERE removal.workspace_id = workspace AND removal.provider = provider_name
           AND removal.restored_at IS NULL)
    )
$$;

-- Whether, at a moment, the connection a result was read from is gone: its provider is stopped, or
-- was stopped since and connected again. False without a provider, as for a rule a script reports.
-- It reads the tables itself instead of calling connector_stopped_at, because lists and totals ask
-- it for every result.
CREATE FUNCTION connector_source_gone(
    workspace text, provider_name text, read_at timestamptz, at_time timestamptz
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN provider_name = 'slack'
            THEN COALESCE(connector_disconnected_at(workspace, 'slack') <= at_time, FALSE)
            ELSE EXISTS (
                SELECT 1 FROM connector_inventory inventory
                WHERE inventory.workspace_id = workspace AND inventory.provider = provider_name
                  AND inventory.disconnected_at <= at_time
            ) END
        OR EXISTS (
            SELECT 1 FROM connector_switches off
            WHERE off.provider = provider_name
              AND (off.workspace_id IS NULL OR off.workspace_id = workspace)
              AND off.updated_at <= at_time
        )
        OR EXISTS (
            SELECT 1 FROM connector_settings_removals removal
            WHERE removal.workspace_id = workspace AND removal.provider = provider_name
              AND removal.removed_at <= at_time
              AND (removal.restored_at IS NULL OR read_at <= removal.restored_at)
        )
$$;

-- Whether a connector's result counts at a moment. A failure and insufficient evidence count until
-- a later run replaces them. Any other result counts for max_days and while its source is there.
CREATE FUNCTION connector_result_counts(
    workspace text, provider_name text, result text, read_at timestamptz, at_time timestamptz,
    max_days integer
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT result IN ('failed', 'insufficient_evidence')
        OR (read_at >= at_time - make_interval(days => max_days)
            AND NOT connector_source_gone(workspace, provider_name, read_at, at_time))
$$;
