-- What a run left out of the test along with a resource and would otherwise fail on, such as an
-- unencrypted volume of a server left out. The volume may have been attached to another server, and
-- failed there, before.
ALTER TABLE connector_check_left_out ADD COLUMN parts jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(parts) = 'array');

-- Whether the run tested no single resource because of what it left out, while this one was in use. A
-- run in which it was judged the service the resource uses. What it failed on is then the service,
-- such as monitoring that is off while only left-out servers run. A stopped server is not in use.
ALTER TABLE connector_check_left_out ADD COLUMN alone boolean NOT NULL DEFAULT false;

-- For a run that had nothing to test: what earlier runs of the test failed on, as their records name
-- it, that is this resource or belongs to it, such as its volume. It left those out.
ALTER TABLE connector_check_left_out ADD COLUMN failed jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(failed) = 'array');

-- As in 0669, and a run that left out a part which the run `earlier` did not leave out left out more.
CREATE OR REPLACE FUNCTION connector_check_leaves_out_more(p_workspace text, p_later text, p_earlier text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_check_left_out later
        WHERE (later.workspace_id, later.check_id) = (p_workspace, p_later)
          AND NOT later.gone
          AND NOT EXISTS (
              SELECT 1 FROM connector_check_left_out earlier
              WHERE (earlier.workspace_id, earlier.check_id, earlier.asset_id)
                  = (p_workspace, p_earlier, later.asset_id)
                AND earlier.parts @> later.parts))
$$;

-- Whether a run that is not applicable ends an earlier failure: it left out everything the failure
-- names, or the failure was about a service that only left-out resources used, and the run judged the
-- service again for each of them that AWS still lists. Any other failure stays open, since the run
-- may only have missed what failed. So does one whose record doesn't name everything that failed.
CREATE FUNCTION connector_check_ended_without_test(p_workspace text, p_run text, p_failure text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT COALESCE((
            SELECT cardinality(connector_check_failing_resources(record)) > 0
                   AND to_jsonb(connector_check_failing_resources(record)) <@ (
                       SELECT COALESCE(jsonb_agg(item), '[]')
                       FROM connector_check_left_out skipped, jsonb_array_elements(skipped.failed) item
                       WHERE (skipped.workspace_id, skipped.check_id) = (p_workspace, p_run)
                         AND NOT skipped.gone)
            FROM connector_check_records
            WHERE (workspace_id, check_id) = (p_workspace, p_failure)), false)
        OR (SELECT COALESCE(bool_and(COALESCE(later.alone OR later.gone, false))
                            AND bool_or(later.alone), false)
            FROM connector_check_left_out failed
            LEFT JOIN connector_check_left_out later
              ON (later.workspace_id, later.check_id, later.asset_id)
               = (p_workspace, p_run, failed.asset_id)
            WHERE (failed.workspace_id, failed.check_id) = (p_workspace, p_failure) AND failed.alone)
$$;

-- As in 0666, but with `connector_check_ended_without_test`. Such a run is still no proof
-- (`connector_check_fixed_by`).
CREATE OR REPLACE FUNCTION connector_check_fixed_before(workspace text, failure_check text, run text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM connector_check_records failure_record
        JOIN checks failure
          ON (failure.workspace_id, failure.id) = (failure_record.workspace_id, failure_record.check_id)
        JOIN checks later_run ON (later_run.workspace_id, later_run.id) = (workspace, run)
        JOIN connector_check_records passed
          ON (passed.workspace_id, passed.provider, passed.rule_id, passed.target_id)
           = (failure_record.workspace_id, failure_record.provider, failure_record.rule_id, failure_record.target_id)
        JOIN checks proof ON (proof.workspace_id, proof.id) = (passed.workspace_id, passed.check_id)
        WHERE failure_record.workspace_id = workspace AND failure_record.check_id = failure_check
          AND ((passed.coverage = 'complete' AND proof.status = 'passed')
               OR (proof.status = 'not_applicable'
                   AND connector_check_ended_without_test(workspace, passed.check_id, failure_check)))
          AND proof.checked_at > failure.checked_at AND proof.checked_at < later_run.checked_at
          AND (NOT connector_check_leaves_out_more(workspace, passed.check_id, failure_check)
               OR NOT connector_check_leaves_out_more(workspace, passed.check_id, run)))
$$;

CREATE OR REPLACE FUNCTION connector_check_over(workspace text, failure_check text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT COALESCE((
        SELECT (run.checked_at > failure.checked_at
                AND (run.status = 'not_applicable' OR (latest.coverage = 'complete' AND run.status = 'passed')))
               OR connector_check_fixed_before(workspace, failure_check, run.id)
        FROM connector_check_records failure_record
        JOIN checks failure
          ON (failure.workspace_id, failure.id) = (failure_record.workspace_id, failure_record.check_id)
        JOIN connector_check_records latest
          ON (latest.workspace_id, latest.provider, latest.rule_id, latest.target_id)
           = (failure_record.workspace_id, failure_record.provider, failure_record.rule_id, failure_record.target_id)
        JOIN checks run ON (run.workspace_id, run.id) = (latest.workspace_id, latest.check_id)
        WHERE failure_record.workspace_id = workspace AND failure_record.check_id = failure_check
          AND (run.status IN ('passed', 'failed')
               OR (run.status = 'not_applicable'
                   AND connector_check_ended_without_test(workspace, latest.check_id, failure_check)))
        ORDER BY run.checked_at DESC, run.status = 'failed', run.id DESC
        LIMIT 1
    ), false)
$$;
