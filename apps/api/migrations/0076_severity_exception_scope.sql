-- A remediation task carries the severity the operator chose when opening it and the due date
-- that severity gives by default. The operator may choose another date with a reason; both
-- dates are kept. GitHub scheduled-check tasks recorded before severities keep none.
ALTER TABLE remediation_tasks
    ADD COLUMN severity text CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    ADD COLUMN default_due_on date
        CHECK (default_due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN due_reason text CHECK (length(due_reason) BETWEEN 1 AND 2000),
    ADD CONSTRAINT remediation_tasks_severity CHECK (
        (source_kind = 'github_scheduled_check'
         AND severity IS NULL AND default_due_on IS NULL AND due_reason IS NULL)
        OR
        (source_kind <> 'github_scheduled_check'
         AND severity IS NOT NULL AND default_due_on IS NOT NULL
         AND (due_on = default_due_on OR due_reason IS NOT NULL))
    );

-- A connector task is opened from one failing run (failure_check_id), which its closure follows.
-- Its default due date counts from the first failing run of its rule and target since the last
-- complete pass, which may be earlier; that run is kept for the task's first failed run.
ALTER TABLE remediation_tasks
    ADD COLUMN first_failure_check_id text,
    ADD FOREIGN KEY (workspace_id, first_failure_check_id) REFERENCES checks (workspace_id, id),
    ADD CONSTRAINT remediation_tasks_first_failure
        CHECK ((first_failure_check_id IS NOT NULL) = (source_kind = 'connector_check'));

-- The opening assignment keeps what the operator saw and chose.
ALTER TABLE remediation_task_history
    ADD COLUMN severity text CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    ADD COLUMN default_due_on date
        CHECK (default_due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN due_on date CHECK (due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD COLUMN due_reason text CHECK (length(due_reason) BETWEEN 1 AND 2000),
    ADD CONSTRAINT remediation_task_history_severity CHECK (severity IS NULL OR kind = 'assigned');

-- A renewal may be proposed on a later run of the same connector subject, so it names the check
-- of the exception it renews as well as its ID. Each exception is still renewed at most once.
ALTER TABLE check_exception_proposals ADD COLUMN renews_check_id text;
UPDATE check_exception_proposals SET renews_check_id = check_id WHERE renews_exception_id IS NOT NULL;

DO $$
DECLARE name text;
BEGIN
    FOR name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'check_exception_proposals'::regclass AND contype = 'f'
          AND pg_get_constraintdef(oid) LIKE '%(workspace_id, check_id, renews_exception_id)%'
    LOOP
        EXECUTE format('ALTER TABLE check_exception_proposals DROP CONSTRAINT %I', name);
    END LOOP;
END $$;

ALTER TABLE check_exception_proposals
    DROP CONSTRAINT check_exception_renewed_once,
    ADD CONSTRAINT check_exception_renews_both
        CHECK ((renews_check_id IS NULL) = (renews_exception_id IS NULL)),
    ADD CONSTRAINT check_exception_renewed_once
        UNIQUE (workspace_id, renews_check_id, renews_exception_id),
    ADD FOREIGN KEY (workspace_id, renews_check_id, renews_exception_id)
        REFERENCES check_exception_proposals (workspace_id, check_id, id);

-- The subject an exception applies to: the provider, rule and target of a connector run. A
-- GitHub change capture checks one pull request, so its exception stays with its own check.
CREATE FUNCTION check_exception_subject(workspace text, check_id text)
RETURNS text LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_array(record.provider, record.rule_id, record.target_id)::text
    FROM connector_check_records record
    WHERE record.workspace_id = workspace AND record.check_id = check_exception_subject.check_id
      AND record.provider <> 'github'
$$;

-- The approved exception that covers a failed connector check, or null. It was decided on a run
-- of the same subject and rule version, before this run, and had not expired when
-- this run finished; no complete passing run of the subject lies between the excepted run and
-- this one. The newest decision wins. Controls have no retired or withdrawn state, so a named
-- compensating control does not end coverage.
CREATE FUNCTION connector_check_covering_exception(workspace text, check_id text)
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
      AND run_record.provider <> 'github'
      AND run.status = 'failed'
      AND decision.decision = 'approved'
      AND run.checked_at > decision.decided_at
      AND run.checked_at < proposal.expires_at
      AND NOT EXISTS (
          SELECT 1 FROM checks proof
          WHERE (proof.workspace_id, proof.id) = (workspace, connector_check_fixed_by(workspace, proposal.check_id))
            AND proof.checked_at < run.checked_at
      )
    ORDER BY decision.decided_at DESC, proposal.id DESC
    LIMIT 1
$$;

-- Later failing runs an exception covered, recorded when each run arrived and never rewritten,
-- so a later change to the rule or the exception cannot change which runs were covered.
CREATE TABLE check_exception_coverage (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    exception_id bigint NOT NULL,
    covered_check_id text NOT NULL,
    rule_version text NOT NULL,
    covered_evidence_revision_digest text NOT NULL
        CHECK (covered_evidence_revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, covered_check_id),
    FOREIGN KEY (workspace_id, check_id, exception_id)
        REFERENCES check_exception_proposals (workspace_id, check_id, id),
    FOREIGN KEY (workspace_id, covered_check_id) REFERENCES checks (workspace_id, id)
);

CREATE INDEX check_exception_coverage_exception
    ON check_exception_coverage (workspace_id, exception_id);
