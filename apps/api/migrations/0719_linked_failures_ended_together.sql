-- As in 0718, except that the older failures are compared with the kinds of later runs, not each with
-- every run: a test that failed on other resources every day, while something was left out or passed over
-- in every run, took a second for each linked result. The answers are the same.
CREATE OR REPLACE FUNCTION linked_failures_ended(p_workspace text, p_check text, p_result text, p_before timestamptz)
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
    covered boolean[]; -- whether it read everything
    skipping text[]; -- those that left out something the newest failed on, or a service in use (`alone`)
    newest int; -- the newest failure
    newest_resources text[];
    ending int; -- the latest run that ended it
    ending_left jsonb;
    clean_pass timestamptz;
    others text[]; -- the older failures that neither this run ended by itself nor a clean pass followed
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

    -- Every older failure must be settled too, or its task is still open: ended by a later run
    -- (`connector_check_ended_without_test`) or proven fixed by a later pass (`connector_check_fixed_by`).
    -- Both ask only what the later run left out or passed over, so of the runs alike in that the latest
    -- answers for all, and of the failures alike the newest does.
    SELECT COALESCE(jsonb_agg(item), '[]') INTO ending_left
    FROM connector_check_left_out skipped, jsonb_array_elements(skipped.failed) item
    WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, ids[ending]) AND NOT skipped.gone;
    -- A pass with nothing left out or passed over proves any failure before it fixed.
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
    others := ARRAY(
        SELECT standing.id
        FROM (
            SELECT run.id, connector_check_failing_resources(failure.record) AS resources
            FROM unnest(ids[:newest - 1], times[:newest - 1], states[:newest - 1]) AS run(id, checked_at, status)
            CROSS JOIN LATERAL (
                SELECT own.record FROM connector_check_records own
                WHERE (own.workspace_id, own.check_id) = (p_workspace, run.id)
                OFFSET 0
            ) failure
            WHERE run.status = 'failed' AND (clean_pass IS NULL OR run.checked_at >= clean_pass)
            OFFSET 0 -- Reads the resources of each record once.
        ) standing
        WHERE cardinality(standing.resources) = 0 OR NOT to_jsonb(standing.resources) <@ ending_left);
    -- Usually none, so the long query below is not even planned.
    IF cardinality(others) > 0 THEN
        IF EXISTS (
            WITH failures AS MATERIALIZED (
                SELECT DISTINCT ON (standing.resources, own.left_out)
                       standing.id, standing.checked_at, standing.resources, own.left_out, own.service
                FROM (
                    SELECT run.id, run.checked_at, connector_check_failing_resources(failure.record) AS resources
                    FROM unnest(ids, times) AS run(id, checked_at)
                    CROSS JOIN LATERAL (
                        SELECT own.record FROM connector_check_records own
                        WHERE (own.workspace_id, own.check_id) = (p_workspace, run.id)
                        OFFSET 0
                    ) failure
                    WHERE run.id = ANY(others)
                    OFFSET 0 -- Reads the resources of each record once.
                ) standing
                CROSS JOIN LATERAL (
                    SELECT COALESCE(jsonb_agg(jsonb_build_array(skipped.asset_id, skipped.parts, skipped.alone)
                                              ORDER BY skipped.asset_id), '[]') AS left_out,
                           COALESCE(bool_or(skipped.alone), false) AS service
                    FROM connector_check_left_out skipped
                    WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, standing.id)
                ) own
                ORDER BY standing.resources, own.left_out, standing.checked_at DESC, standing.id DESC
            ), passes AS MATERIALIZED (
                SELECT DISTINCT ON (own.left_out, own.untested) run.id, run.checked_at, own.untested
                FROM unnest(ids, times, states, covered) AS run(id, checked_at, status, complete)
                CROSS JOIN LATERAL (
                    SELECT ARRAY(SELECT jsonb_build_array(skipped.asset_id, skipped.parts)
                                 FROM connector_check_left_out skipped
                                 WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, run.id)
                                   AND NOT skipped.gone
                                 ORDER BY skipped.asset_id) AS left_out,
                           ARRAY(SELECT passed_over.failed FROM connector_check_untested passed_over
                                 WHERE (passed_over.workspace_id, passed_over.check_id) = (p_workspace, run.id)
                                 ORDER BY passed_over.failed) AS untested
                ) own
                WHERE run.status = 'passed' AND run.complete
                ORDER BY own.left_out, own.untested, run.checked_at DESC
            ), proofs AS MATERIALIZED (
                -- Which passes left no more out than the failures did.
                SELECT kind.left_out, pass.checked_at, pass.untested
                FROM (SELECT DISTINCT ON (failures.left_out) failures.left_out, failures.id FROM failures
                      ORDER BY failures.left_out) kind
                JOIN passes pass ON NOT connector_check_leaves_out_more(p_workspace, pass.id, kind.id)
            ), endings AS MATERIALIZED (
                SELECT DISTINCT ON (own.left_out) run.id, run.checked_at, own.resources
                FROM unnest(ids, times, states) AS run(id, checked_at, status)
                CROSS JOIN LATERAL (
                    SELECT jsonb_agg(jsonb_build_array(skipped.asset_id, skipped.failed, skipped.gone, skipped.alone)
                                     ORDER BY skipped.asset_id) AS left_out,
                           COALESCE((SELECT jsonb_agg(item)
                                     FROM connector_check_left_out named, jsonb_array_elements(named.failed) item
                                     WHERE (named.workspace_id, named.check_id) = (p_workspace, run.id)
                                       AND NOT named.gone), '[]') AS resources
                    FROM connector_check_left_out skipped
                    WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, run.id)
                ) own
                WHERE run.status = 'not_applicable' AND own.left_out IS NOT NULL
                ORDER BY own.left_out, run.checked_at DESC
            )
            SELECT 1 FROM failures failure
            WHERE NOT EXISTS (
                      SELECT 1 FROM proofs proof
                      WHERE proof.left_out = failure.left_out AND proof.checked_at > failure.checked_at
                        AND CASE WHEN cardinality(failure.resources) = 0 THEN '' <> ALL(proof.untested)
                                 ELSE NOT failure.resources && array_remove(proof.untested, '') END)
              AND NOT EXISTS (
                      SELECT 1 FROM endings later
                      WHERE later.checked_at > failure.checked_at
                        -- Only a failure of a service in use can have ended without its resources left out.
                        AND CASE WHEN failure.service
                                 THEN connector_check_ended_without_test(p_workspace, later.id, failure.id)
                                 ELSE cardinality(failure.resources) > 0
                                      AND to_jsonb(failure.resources) <@ later.resources END)
        ) THEN
            RETURN;
        END IF;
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
