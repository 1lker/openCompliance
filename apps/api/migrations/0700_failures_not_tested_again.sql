-- What earlier runs of a test failed on and a run that passed did not test again, as the records of
-- the failures name it, such as a server that is stopped. A failure that names nothing is ''. A
-- resource that is gone is not listed: nothing of it is left to test.
CREATE TABLE connector_check_untested (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    failed text NOT NULL,
    PRIMARY KEY (workspace_id, check_id, failed),
    FOREIGN KEY (workspace_id, check_id)
        REFERENCES connector_check_records (workspace_id, check_id) ON DELETE CASCADE
);

-- As in 0666, and a pass whose run did not test again what failed proves nothing fixed. A run from
-- before this table, or of a connector that does not tell what it skipped, counts as before. Whether
-- a failure is over (`connector_check_over`, `connector_check_fixed_before`) does not depend on it, so
-- a later failure is still a new one.
CREATE OR REPLACE FUNCTION connector_check_fixed_by(workspace text, failure_check text)
RETURNS text LANGUAGE sql STABLE AS $$
    SELECT proof.id
    FROM connector_check_records failure_record
    JOIN checks failure
      ON (failure.workspace_id, failure.id) = (failure_record.workspace_id, failure_record.check_id)
    JOIN connector_check_records later
      ON (later.workspace_id, later.provider, later.rule_id, later.target_id)
       = (failure_record.workspace_id, failure_record.provider, failure_record.rule_id, failure_record.target_id)
    JOIN checks proof ON (proof.workspace_id, proof.id) = (later.workspace_id, later.check_id)
    WHERE failure_record.workspace_id = workspace AND failure_record.check_id = failure_check
      AND later.coverage = 'complete' AND proof.status = 'passed'
      AND proof.checked_at > failure.checked_at
      AND NOT connector_check_leaves_out_more(workspace, later.check_id, failure_check)
      AND NOT EXISTS (
          SELECT 1 FROM connector_check_untested untested
          WHERE (untested.workspace_id, untested.check_id) = (workspace, later.check_id)
            AND CASE WHEN untested.failed = ''
                     THEN cardinality(connector_check_failing_resources(failure_record.record)) = 0
                     ELSE untested.failed = ANY(connector_check_failing_resources(failure_record.record))
                END)
    ORDER BY proof.checked_at, proof.id
    LIMIT 1
$$;
