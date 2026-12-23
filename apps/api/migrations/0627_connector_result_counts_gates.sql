-- The rule of 0611 in parts, so that a query over many results asks the whole of it only for the few
-- whose source was turned off or whose target left. The rest is a comparison of dates.

-- The part that reads no table: how long a result counts by itself.
CREATE FUNCTION connector_result_in_time(
    result text, read_at timestamptz, at_time timestamptz, max_days integer
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT result IN ('failed', 'insufficient_evidence')
        OR read_at >= at_time - make_interval(days => max_days)
$$;

-- Every connector that `connector_source_gone` can name for the workspace, at any moment. The results
-- of the others lost no source.
CREATE FUNCTION connector_sources_stopped(workspace text)
RETURNS TABLE (provider text) LANGUAGE sql STABLE AS $$
    SELECT inventory.provider FROM connector_inventory inventory
    WHERE inventory.workspace_id = workspace AND inventory.disconnected_at IS NOT NULL
    UNION ALL
    SELECT off.provider FROM connector_switches off
    WHERE off.workspace_id IS NULL OR off.workspace_id = workspace
    UNION ALL
    SELECT removal.provider FROM connector_settings_removals removal
    WHERE removal.workspace_id = workspace
    UNION ALL
    SELECT 'slack' WHERE connector_disconnected_at(workspace, 'slack') IS NOT NULL
$$;

CREATE OR REPLACE FUNCTION connector_result_counts(
    workspace text, provider_name text, target text, result text, read_at timestamptz,
    at_time timestamptz, max_days integer
) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT connector_result_in_time(result, read_at, at_time, max_days)
        AND (result IN ('failed', 'insufficient_evidence')
             OR NOT connector_source_gone(workspace, provider_name, read_at, at_time))
        AND NOT connector_repository_left(workspace, provider_name, target, result, read_at, at_time)
$$;
