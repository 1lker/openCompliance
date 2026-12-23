-- The first check that proves a failed connector check fixed; null while none does. The rule is
-- unchanged: a later run of the same rule and target that collected everything it asked for and
-- passed. It now stands in this one query. Before, connector_check_proves read both records again
-- for every run of the target, so a page that asks about each open task became slow.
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
    ORDER BY proof.checked_at, proof.id
    LIMIT 1
$$;

-- Nothing else asked it.
DROP FUNCTION connector_check_proves(text, text, text);
