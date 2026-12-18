-- An exception may accept only some of the resources a failed run failed on (a bucket, a
-- function, a user). NULL accepts the whole rule and target, as every exception did before.
ALTER TABLE check_exception_proposals
    ADD COLUMN accepted_resources text[]
    CHECK (accepted_resources IS NULL OR (
        cardinality(accepted_resources) BETWEEN 1 AND 100
        AND array_position(accepted_resources, NULL) IS NULL
    ));

-- The IDs of the resources a connector record says its run failed on, sorted; empty when it
-- names none.
CREATE FUNCTION connector_check_failing_resources(record jsonb)
RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT COALESCE(array_agg(resource->>'id' ORDER BY resource->>'id'), ARRAY[]::text[])
    FROM jsonb_array_elements(
        CASE WHEN jsonb_typeof($1->'failingResources') = 'array'
             THEN $1->'failingResources' ELSE '[]'::jsonb END
    ) resource
$$;

-- Whether an exception accepting the resources `accepted` (NULL: the whole rule and target)
-- accepts every failure of the run `check_id`: the run read everything, names every resource
-- it failed on, and each is accepted. Incomplete evidence is never accepted by a resource list.
CREATE FUNCTION check_exception_accepts_run(workspace text, check_id text, accepted text[])
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT $3 IS NULL OR COALESCE((
        SELECT record.coverage = 'complete'
           AND cardinality(connector_check_failing_resources(record.record)) > 0
           AND connector_check_failing_resources(record.record) <@ $3
        FROM connector_check_records record
        WHERE (record.workspace_id, record.check_id) = ($1, $2)
    ), false)
$$;

-- A GitHub repository or organization test has a subject like any other connector test; only
-- the change approval capture, addressed by its pull request and not by its record, has none.
CREATE OR REPLACE FUNCTION check_exception_subject(workspace text, check_id text)
RETURNS text LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_array(record.provider, record.rule_id, record.target_id)::text
    FROM connector_check_records record
    WHERE record.workspace_id = workspace AND record.check_id = check_exception_subject.check_id
      AND record.rule_id <> 'github.change-approval'
$$;

CREATE OR REPLACE FUNCTION connector_check_covering_exception(workspace text, check_id text)
RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT proposal.id
    FROM connector_check_records run_record
    JOIN checks run ON (run.workspace_id, run.id) = (run_record.workspace_id, run_record.check_id)
    JOIN connector_check_records excepted_record
      ON (excepted_record.workspace_id, excepted_record.provider, excepted_record.rule_id,
          excepted_record.rule_version, excepted_record.target_id)
       = (run_record.workspace_id, run_record.provider, run_record.rule_id,
          run_record.rule_version, run_record.target_id)
    JOIN check_exception_proposals proposal
      ON (proposal.workspace_id, proposal.check_id) = (excepted_record.workspace_id, excepted_record.check_id)
    JOIN check_exception_decisions decision
      ON (decision.workspace_id, decision.check_id, decision.exception_id)
       = (proposal.workspace_id, proposal.check_id, proposal.id)
    WHERE run_record.workspace_id = workspace
      AND run_record.check_id = connector_check_covering_exception.check_id
      AND run_record.rule_id <> 'github.change-approval'
      AND run.status = 'failed'
      AND decision.decision = 'approved'
      AND run.checked_at > decision.decided_at
      AND run.checked_at < proposal.expires_at
      AND check_exception_accepts_run(workspace, run.id, proposal.accepted_resources)
      AND NOT EXISTS (
          SELECT 1 FROM checks proof
          WHERE (proof.workspace_id, proof.id) = (workspace, connector_check_fixed_by(workspace, proposal.check_id))
            AND proof.checked_at < run.checked_at
      )
    ORDER BY decision.decided_at DESC, proposal.id DESC
    LIMIT 1
$$;
