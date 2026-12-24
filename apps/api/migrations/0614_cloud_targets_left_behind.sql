-- The rule for a repository out of scope, now for an Azure subscription and a Google Cloud project.
-- No member decides on one of them: the connector's settings name what it reads, or a complete walk
-- of the Google Cloud organization lists it. No run reads one that is gone from there, so none could
-- ever replace its last result.

-- The targets `gone` leave, as far as they have a result.
CREATE FUNCTION connector_targets_gone(workspace text, provider_name text, gone text[])
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    changed text[];
BEGIN
    WITH leaving AS (
        INSERT INTO connector_repositories_left AS known
            (workspace_id, provider, repository_id, left_at)
        SELECT DISTINCT workspace, provider_name, head.target_id, statement_timestamp()
        FROM live_connector_heads head
        WHERE (head.workspace_id, head.provider) = (workspace, provider_name)
          AND head.target_id = ANY(gone)
        ON CONFLICT (workspace_id, provider, repository_id) DO UPDATE
            SET left_at = EXCLUDED.left_at, left_by_member_id = NULL,
                returned_at = NULL, dropped_at = NULL
            WHERE known.returned_at IS NOT NULL
        RETURNING known.repository_id
    )
    SELECT array_agg(repository_id) INTO changed FROM leaving;
    -- An open task on one of its failures can be closed without proof, which no run can give.
    INSERT INTO removed_connector_check_records (workspace_id, check_id, provider, removed_at)
    SELECT workspace, waiting.check_id, provider_name, statement_timestamp()
    FROM unnest(changed) AS target(id)
    CROSS JOIN LATERAL connector_repository_task_checks(workspace, provider_name, target.id) waiting
    ON CONFLICT (workspace_id, check_id) DO NOTHING;
END
$$;

-- The targets `back` are read again: what was read since `read_from` counts, and nothing older. A run
-- that began before a target left, and ends after it, says nothing about it.
CREATE FUNCTION connector_targets_back(
    workspace text, provider_name text, back text[], read_from timestamptz
) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    changed text[];
BEGIN
    WITH returning_targets AS (
        UPDATE connector_repositories_left known
        SET returned_at = read_from
        WHERE (known.workspace_id, known.provider) = (workspace, provider_name)
          AND known.repository_id = ANY(back) AND known.returned_at IS NULL
          AND known.left_at <= read_from
        RETURNING known.repository_id
    )
    SELECT array_agg(repository_id) INTO changed FROM returning_targets;
    DELETE FROM removed_connector_check_records marker
    USING unnest(changed) AS target(id)
    CROSS JOIN LATERAL connector_repository_task_checks(workspace, provider_name, target.id) waiting
    WHERE marker.workspace_id = workspace AND marker.provider = provider_name
      AND marker.record IS NULL AND marker.check_id = waiting.check_id;
END
$$;

-- Records everything a connector reads, as known at `read_from`: a target with a result that is not
-- among `targets` leaves, and one of them that had left is back. One that was read or came back after
-- `read_from` stays: a run that began before then does not know of it.
CREATE FUNCTION note_connector_targets(
    workspace text, provider_name text, targets text[], read_from timestamptz
) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    -- A connector that reads nothing has not said what is gone.
    IF cardinality(targets) = 0 THEN
        RETURN;
    END IF;
    PERFORM connector_targets_gone(workspace, provider_name, ARRAY(
        SELECT head.target_id FROM live_connector_heads head
        WHERE (head.workspace_id, head.provider) = (workspace, provider_name)
          AND NOT head.target_id = ANY(targets) AND head.target_id NOT LIKE 'prowler:%'
        GROUP BY head.target_id
        HAVING max(head.checked_at) <= read_from
           AND NOT EXISTS (
               SELECT 1 FROM connector_repositories_left known
               WHERE (known.workspace_id, known.provider, known.repository_id)
                     = (workspace, provider_name, head.target_id)
                 AND known.returned_at > read_from)
    ));
    PERFORM connector_targets_back(workspace, provider_name, targets, read_from);
END
$$;
