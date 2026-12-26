-- The run that ended every failure of a linked result's test on its target since the result, itself
-- included, although it had nothing left to test: all that failed is left out of the tests
-- (`connector_check_ended_without_test`, as for the tasks on those failures). It is the latest run that
-- ended the newest failure; an older failure may also have been ended by another run or proven fixed.
-- `p_result` is the result the check was linked with. `stands` is false once a later result speaks for
-- the link instead. With `p_before` it is the answer of that moment; NULL is now.
-- In PL/pgSQL, so that the long queries that read many links do not plan it again each time.
CREATE FUNCTION linked_failures_ended(p_workspace text, p_check text, p_result text, p_before timestamptz)
RETURNS TABLE (check_id text, checked_at timestamptz, stands boolean) LANGUAGE plpgsql STABLE AS $$
DECLARE
    linked record;
    newest record;
    candidate record;
    ending record;
    later_status text;
BEGIN
    -- Most workspaces leave nothing out.
    IF p_result = 'not_applicable' OR NOT EXISTS (
        SELECT 1 FROM connector_check_left_out skipped WHERE skipped.workspace_id = p_workspace
    ) THEN
        RETURN;
    END IF;
    SELECT own.provider, own.rule_id, own.target_id, live_connector_scope(own) AS scope, run.checked_at
    INTO linked
    FROM connector_check_records own
    JOIN checks run ON (run.workspace_id, run.id) = (own.workspace_id, own.check_id)
    WHERE (own.workspace_id, own.check_id) = (p_workspace, p_check);
    -- Nor did most runs of a target.
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM connector_check_left_out skipped
        JOIN connector_check_records other
          ON (other.workspace_id, other.check_id) = (skipped.workspace_id, skipped.check_id)
        WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
            = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
    ) THEN
        RETURN;
    END IF;

    SELECT run.id, run.checked_at, connector_check_failing_resources(other.record) AS resources INTO newest
    FROM connector_check_records other
    JOIN checks run ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
    WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
        = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
      AND live_connector_scope(other) = linked.scope
      AND run.status = 'failed' AND run.tombstoned_at IS NULL
      AND run.checked_at >= linked.checked_at AND (p_before IS NULL OR run.checked_at < p_before)
    ORDER BY run.checked_at DESC, run.id DESC LIMIT 1;
    -- A failure that does not count itself replaced nothing.
    IF NOT FOUND
       OR NOT connector_result_counts(p_workspace, linked.provider, linked.target_id, 'failed',
                                      newest.checked_at, COALESCE(p_before, statement_timestamp()), NULL)
       OR NOT test_rule_needed(p_workspace, linked.provider, linked.rule_id) THEN
        RETURN;
    END IF;

    -- The latest run that ended it. Only a run that left out something it failed on, or a service in use
    -- (`alone`), can have.
    FOR candidate IN
        SELECT run.id, run.checked_at
        FROM (
            SELECT run.id, run.checked_at
            FROM connector_check_records other
            JOIN checks run ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
            WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
                = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
              AND live_connector_scope(other) = linked.scope
              AND run.status = 'not_applicable' AND run.tombstoned_at IS NULL
              AND run.checked_at > newest.checked_at AND (p_before IS NULL OR run.checked_at < p_before)
            ORDER BY run.checked_at DESC, run.id DESC
            OFFSET 0 -- Keeps the condition below out, so that the loop asks it of the newest runs only.
        ) run
        WHERE EXISTS (SELECT 1 FROM connector_check_left_out skipped
                      WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, run.id)
                        AND (skipped.alone OR skipped.failed ?| newest.resources))
    LOOP
        IF connector_check_ended_without_test(p_workspace, candidate.id, newest.id) THEN
            ending := candidate;
            EXIT;
        END IF;
    END LOOP;
    IF ending IS NULL THEN
        RETURN;
    END IF;

    -- Every older failure must be settled too, or its task is still open.
    IF EXISTS (
        SELECT 1 FROM connector_check_records other
        JOIN checks failure ON (failure.workspace_id, failure.id) = (other.workspace_id, other.check_id)
        WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
            = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
          AND live_connector_scope(other) = linked.scope
          AND failure.status = 'failed' AND failure.tombstoned_at IS NULL
          AND failure.checked_at >= linked.checked_at AND failure.checked_at <= newest.checked_at
          AND failure.id <> newest.id
          AND CASE
                  WHEN connector_check_ended_without_test(p_workspace, ending.id, failure.id) THEN false
                  WHEN EXISTS (
                      SELECT 1 FROM checks proof
                      WHERE (proof.workspace_id, proof.id)
                          = (p_workspace, connector_check_fixed_by(p_workspace, failure.id))
                        AND (p_before IS NULL OR proof.checked_at < p_before)
                  ) THEN false
                  ELSE NOT EXISTS (
                      SELECT 1 FROM connector_check_records untested
                      JOIN checks run ON (run.workspace_id, run.id) = (untested.workspace_id, untested.check_id)
                      WHERE (untested.workspace_id, untested.provider, untested.rule_id, untested.target_id)
                          = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
                        AND live_connector_scope(untested) = linked.scope
                        AND run.status = 'not_applicable' AND run.tombstoned_at IS NULL
                        AND run.checked_at > failure.checked_at
                        AND (p_before IS NULL OR run.checked_at < p_before)
                        AND connector_check_ended_without_test(p_workspace, run.id, failure.id))
              END
    ) THEN
        RETURN;
    END IF;

    check_id := ending.id;
    checked_at := ending.checked_at;
    stands := true;
    -- A pass since the newest failure speaks, but for a linked failure only once that is proven fixed.
    IF EXISTS (
        SELECT 1 FROM connector_check_records other
        JOIN checks run ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
        WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
            = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
          AND live_connector_scope(other) = linked.scope
          AND run.status = 'passed' AND run.tombstoned_at IS NULL
          AND run.checked_at > newest.checked_at AND (p_before IS NULL OR run.checked_at < p_before)
    ) AND (p_result <> 'failed' OR EXISTS (
        SELECT 1 FROM checks proof
        WHERE (proof.workspace_id, proof.id)
            = (p_workspace, connector_check_fixed_by(p_workspace, p_check))
          AND (p_before IS NULL OR proof.checked_at < p_before)
    )) THEN
        stands := false;
    ELSIF p_result <> 'passed' THEN
        -- An unreadable run speaks while it is the newest.
        SELECT run.status::text INTO later_status
        FROM connector_check_records other
        JOIN checks run ON (run.workspace_id, run.id) = (other.workspace_id, other.check_id)
        WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
            = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
          AND live_connector_scope(other) = linked.scope
          AND run.tombstoned_at IS NULL AND (p_before IS NULL OR run.checked_at < p_before)
        ORDER BY run.checked_at DESC, run.id DESC LIMIT 1;
        stands := later_status <> 'insufficient_evidence';
    END IF;
    RETURN NEXT;
END $$;
