-- A member may leave one cloud resource, such as a trial database, out of the tests, with a reason.
-- The decision is an entry of the resource's own history, so who decided, when and why stay there.
DO $$
DECLARE
    installed text;
BEGIN
    SELECT conname INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'asset_events'::regclass AND contype = 'c'
      AND pg_get_expr(conbin, conrelid) LIKE '%review_scheduled%';
    EXECUTE format('ALTER TABLE asset_events DROP CONSTRAINT %I', installed);
END $$;
ALTER TABLE asset_events ADD CONSTRAINT asset_events_event_check CHECK (event IN (
    'appeared', 'renamed', 'changed', 'not_seen', 'removed', 'returned',
    'recorded', 'owner_assigned', 'scope_assigned', 'classified', 'described', 'review_scheduled',
    'retired', 'left_out_of_tests', 'tested_again'
));
ALTER TABLE asset_events ADD CONSTRAINT asset_events_left_out_reason CHECK (
    event <> 'left_out_of_tests'
    OR (member_id IS NOT NULL AND COALESCE(length(after->>'reason') BETWEEN 1 AND 2000, false))
);

-- The entry that leaves an asset out of the tests now; null while it is tested. It ends when a
-- member takes it back or retires the asset, when the source lists the asset again after it was
-- gone, and when the source gives it another resource ID than it had: what has the same name then
-- is another resource.
CREATE FUNCTION asset_left_out_of_tests(p_workspace text, p_asset bigint)
RETURNS bigint LANGUAGE sql STABLE AS $$
    SELECT newest.id
    FROM (SELECT event.event, event.id, event.after FROM asset_events event
          WHERE (event.workspace_id, event.asset_id) = (p_workspace, p_asset)
            AND event.event IN ('left_out_of_tests', 'tested_again', 'returned', 'retired')
          ORDER BY event.id DESC LIMIT 1) newest
    JOIN assets asset ON (asset.workspace_id, asset.id) = (p_workspace, p_asset)
    WHERE newest.event = 'left_out_of_tests'
      AND newest.after->>'resourceId' IS NOT DISTINCT FROM asset.details->>'resourceId'
$$;

-- The resources a run left out of one check, each with the decision it followed.
CREATE TABLE connector_check_left_out (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    asset_id bigint NOT NULL,
    event_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, check_id, asset_id),
    FOREIGN KEY (workspace_id, check_id)
        REFERENCES connector_check_records (workspace_id, check_id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, asset_id, event_id)
        REFERENCES asset_events (workspace_id, asset_id, id)
);
CREATE INDEX connector_check_left_out_event
    ON connector_check_left_out (workspace_id, asset_id, event_id);

-- Whether the run `later` left out a resource that the run `earlier` still tested.
CREATE FUNCTION connector_check_leaves_out_more(p_workspace text, p_later text, p_earlier text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM connector_check_left_out later
        WHERE (later.workspace_id, later.check_id) = (p_workspace, p_later)
          AND NOT EXISTS (
              SELECT 1 FROM connector_check_left_out earlier
              WHERE (earlier.workspace_id, earlier.check_id, earlier.asset_id)
                  = (p_workspace, p_earlier, later.asset_id)))
$$;

-- As in 0600, and a run that no longer tested everything the failed run did proves nothing fixed:
-- the resource that failed may be the one left out.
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
    ORDER BY proof.checked_at, proof.id
    LIMIT 1
$$;

-- Whether a failure was over before the run `run`: a complete pass between the two tested all that
-- the failed run did, or at least all that `run` did, so that what `run` found is new. A run that
-- had nothing to test counts as such a pass only when it left out more than the failed run did.
CREATE FUNCTION connector_check_fixed_before(workspace text, failure_check text, run text)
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
                   AND connector_check_leaves_out_more(workspace, passed.check_id, failure_check)))
          AND proof.checked_at > failure.checked_at AND proof.checked_at < later_run.checked_at
          AND (NOT connector_check_leaves_out_more(workspace, passed.check_id, failure_check)
               OR NOT connector_check_leaves_out_more(workspace, passed.check_id, run)))
$$;

-- Whether a failure is over now, which asks less than a proof that it was fixed
-- (`connector_check_fixed_by`): a complete pass came after it, and nothing that pass left out is
-- tested again since. A later run that could not decide changes nothing.
CREATE FUNCTION connector_check_over(workspace text, failure_check text)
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
                   AND connector_check_leaves_out_more(workspace, latest.check_id, failure_check)))
        ORDER BY run.checked_at DESC, run.status = 'failed', run.id DESC
        LIMIT 1
    ), false)
$$;

-- As in 0532, with the end of the accepted failure told by the function above.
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
      AND NOT connector_check_fixed_before(workspace, proposal.check_id, run.id)
    ORDER BY decision.decided_at DESC, proposal.id DESC
    LIMIT 1
$$;

-- A failing check whose task may be closed without proof because later runs left resources out. Its
-- source is still read, so no screen calls it disconnected.
ALTER TABLE removed_connector_check_records ADD COLUMN left_out boolean NOT NULL DEFAULT false;

-- A task closed because of that says so: its connector was never disconnected.
ALTER TABLE remediation_tasks ADD COLUMN closed_resources_left_out_at timestamptz;
DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'remediation_tasks'::regclass AND conname = 'remediation_tasks_closure';
    ALTER TABLE remediation_tasks DROP CONSTRAINT remediation_tasks_closure;
    EXECUTE format(
        'ALTER TABLE remediation_tasks ADD CONSTRAINT remediation_tasks_closure CHECK (
             (closed_resources_left_out_at IS NULL AND (%s))
             OR (source_kind = ''connector_check'' AND closed_resources_left_out_at IS NOT NULL
                 AND closure_note IS NOT NULL AND verified_by IS NOT NULL AND verified_at IS NOT NULL
                 AND num_nonnulls(closed_connector_disconnected_at, proof_run_id, proof_check_id,
                                  fix_document_id, fix_document_version, fixed_by, fixed_at) = 0))',
        installed
    );
END $$;

DO $$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO STRICT installed FROM pg_constraint
    WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check';
    ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
    EXECUTE format(
        'ALTER TABLE access_events ADD CONSTRAINT access_events_kind_check CHECK ((%s) OR kind IN (%L, %L))',
        installed, 'asset_left_out_of_tests', 'asset_tested_again'
    );
END $$;
