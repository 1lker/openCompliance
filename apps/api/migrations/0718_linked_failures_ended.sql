-- The run that ended every failure of a linked result's test on its target since the result, itself
-- included, although it had nothing left to test: all that failed is left out of the tests
-- (`connector_check_ended_without_test`, as for the tasks on those failures). It is the latest run that
-- ended the newest failure; an older failure may also have been ended by another run or proven fixed.
-- `p_result` is the result the check was linked with. `result` is what the link counts as: not applicable,
-- insufficient evidence once its source or target is gone or its test does not count, or NULL when a later result speaks for it instead.
-- With `p_before` it is the answer of that moment; NULL is now.
-- In PL/pgSQL, so that the long queries that read many links do not plan it again each time.
CREATE FUNCTION linked_failures_ended(p_workspace text, p_check text, p_result text, p_before timestamptz)
RETURNS TABLE (check_id text, checked_at timestamptz, result check_status) LANGUAGE plpgsql STABLE
ROWS 1 -- The default, 1,000, makes PostgreSQL compile every query that reads links, for seconds each.
AS $$
DECLARE
    linked record;
    -- The runs of the test on the target since the linked one, oldest first. Read once: a test can have
    -- run every day for years.
    ids text[];
    times timestamptz[];
    states text[];
    covered boolean[];
    skipping text[]; -- those that left out something the newest failed on, or a service in use (`alone`)
    newest int; -- the newest failure
    newest_resources text[];
    ending int; -- the latest run that ended it
    ending_left jsonb;
    clean_pass timestamptz;
    speaks boolean;
    at_time timestamptz := COALESCE(p_before, statement_timestamp());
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

    SELECT array_agg(run.id ORDER BY run.checked_at, run.id),
           array_agg(run.checked_at ORDER BY run.checked_at, run.id),
           array_agg(run.status::text ORDER BY run.checked_at, run.id),
           array_agg(run.coverage = 'complete' ORDER BY run.checked_at, run.id)
    INTO ids, times, states, covered
    FROM (
        SELECT result.id, result.checked_at, result.status, other.coverage
        FROM connector_check_records other
        CROSS JOIN LATERAL (
            SELECT judged.id, judged.checked_at, judged.status, judged.tombstoned_at FROM checks judged
            WHERE (judged.workspace_id, judged.id) = (p_workspace, other.check_id)
            OFFSET 0 -- Looks each run up by its ID; the planner may otherwise read the whole workspace.
        ) result
        WHERE (other.workspace_id, other.provider, other.rule_id, other.target_id)
            = (p_workspace, linked.provider, linked.rule_id, linked.target_id)
          AND live_connector_scope(other) = linked.scope
          AND result.tombstoned_at IS NULL
          AND result.checked_at >= linked.checked_at AND (p_before IS NULL OR result.checked_at < p_before)
    ) run;
    newest := array_length(ids, 1) + 1 - array_position(
        ARRAY(SELECT state FROM unnest(states) WITH ORDINALITY AS listed(state, place) ORDER BY place DESC),
        'failed');
    -- Usually the failure is the latest run.
    IF newest IS NULL OR newest = array_length(ids, 1) THEN
        RETURN;
    END IF;
    SELECT connector_check_failing_resources(failure.record) INTO newest_resources
    FROM connector_check_records failure
    WHERE (failure.workspace_id, failure.check_id) = (p_workspace, ids[newest]);
    skipping := ARRAY(
        SELECT run.id FROM unnest(ids[newest + 1:]) AS run(id)
        WHERE (SELECT bool_or(skipped.alone OR skipped.failed ?| newest_resources)
               FROM connector_check_left_out skipped
               WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, run.id)));
    FOR place IN REVERSE array_length(ids, 1)..newest + 1 LOOP
        IF states[place] = 'not_applicable' AND times[place] > times[newest] AND ids[place] = ANY(skipping)
           AND connector_check_ended_without_test(p_workspace, ids[place], ids[newest]) THEN
            ending := place;
            EXIT;
        END IF;
    END LOOP;
    IF ending IS NULL THEN
        RETURN;
    END IF;

    -- Every older failure must be settled too, or its task is still open. They are judged together, first
    -- without those that the same run ended or that a pass with nothing left out or passed over followed,
    -- which proves any failure before it fixed.
    SELECT COALESCE(jsonb_agg(item), '[]') INTO ending_left
    FROM connector_check_left_out skipped, jsonb_array_elements(skipped.failed) item
    WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, ids[ending]) AND NOT skipped.gone;
    FOR place IN REVERSE array_length(ids, 1)..1 LOOP
        CONTINUE WHEN states[place] <> 'passed' OR NOT covered[place];
        IF NOT EXISTS (SELECT 1 FROM connector_check_left_out skipped
                       WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, ids[place])
                         AND NOT skipped.gone)
           AND NOT EXISTS (SELECT 1 FROM connector_check_untested untested
                           WHERE (untested.workspace_id, untested.check_id) = (p_workspace, ids[place])) THEN
            clean_pass := times[place];
            EXIT;
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT 1 FROM (
            -- Of the failures on the same resources with the same ones left out, the newest answers for
            -- all: whatever ended it or proved it fixed came after the others too.
            SELECT DISTINCT ON (alike.resources, alike.left_out) alike.id, alike.checked_at
            FROM (
                SELECT standing.id, standing.checked_at, standing.resources,
                       (SELECT jsonb_agg(jsonb_build_array(skipped.asset_id, skipped.parts, skipped.alone)
                                         ORDER BY skipped.asset_id)
                        FROM connector_check_left_out skipped
                        WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, standing.id)) AS left_out
                FROM (
                    SELECT run.id, run.checked_at, connector_check_failing_resources(failure.record) AS resources
                    FROM unnest(ids[:newest - 1], times[:newest - 1], states[:newest - 1])
                         AS run(id, checked_at, status)
                    CROSS JOIN LATERAL (
                        SELECT own.record FROM connector_check_records own
                        WHERE (own.workspace_id, own.check_id) = (p_workspace, run.id)
                        OFFSET 0
                    ) failure
                    WHERE run.status = 'failed' AND (clean_pass IS NULL OR run.checked_at >= clean_pass)
                    OFFSET 0 -- Reads the resources of each record once.
                ) standing
                WHERE cardinality(standing.resources) = 0 OR NOT to_jsonb(standing.resources) <@ ending_left
            ) alike
            ORDER BY alike.resources, alike.left_out, alike.checked_at DESC, alike.id DESC
        ) failure
        WHERE CASE
                  WHEN connector_check_ended_without_test(p_workspace, ids[ending], failure.id) THEN false
                  WHEN EXISTS (
                      SELECT 1 FROM checks proof
                      WHERE (proof.workspace_id, proof.id)
                          = (p_workspace, connector_check_fixed_by(p_workspace, failure.id))
                        AND (p_before IS NULL OR proof.checked_at < p_before)
                  ) THEN false
                  ELSE NOT EXISTS (
                      SELECT 1 FROM unnest(ids, times, states) AS untested(id, checked_at, status)
                      WHERE untested.status = 'not_applicable' AND untested.checked_at > failure.checked_at
                        AND connector_check_ended_without_test(p_workspace, untested.id, failure.id))
              END
    ) THEN
        RETURN;
    END IF;

    check_id := ids[ending];
    checked_at := times[ending];
    -- A pass since the newest failure speaks, but for a linked failure only once that is proven fixed.
    speaks := EXISTS (
        SELECT 1 FROM unnest(times, states) AS run(at, status)
        WHERE run.status = 'passed' AND run.at > times[newest]
    ) AND (p_result <> 'failed' OR EXISTS (
        SELECT 1 FROM checks proof
        WHERE (proof.workspace_id, proof.id)
            = (p_workspace, connector_check_fixed_by(p_workspace, p_check))
          AND (p_before IS NULL OR proof.checked_at < p_before)
    ))
    -- An unreadable run speaks while it is the newest.
    OR (p_result <> 'passed' AND states[array_length(states, 1)] = 'insufficient_evidence');
    IF NOT speaks THEN
        -- What nobody reads any more no longer says that the resources are left out: a source that is
        -- disconnected, or a repository, project, subscription, domain or account that is out of scope.
        -- Nor does a test that does not count in the workspace.
        result := CASE
            WHEN connector_source_gone(p_workspace, linked.provider, times[ending], at_time)
              OR connector_repository_left(p_workspace, linked.provider, linked.target_id, 'not_applicable',
                                           times[ending], at_time)
              OR (linked.provider = 'aws' AND EXISTS (
                      SELECT 1 FROM aws_accounts account
                      WHERE (account.workspace_id, account.account_id) = (p_workspace, linked.target_id)
                        AND (account.removed_at < at_time
                             OR (account.added_at < at_time AND times[ending] < account.added_at))))
              OR NOT test_rule_needed(p_workspace, linked.provider, linked.rule_id)
            THEN 'insufficient_evidence' ELSE 'not_applicable' END;
    END IF;
    RETURN NEXT;
END $$;
