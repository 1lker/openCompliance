-- Remediation tasks and check exceptions cover failed checks from every connector.
-- The GitHub scheduled-check tables keep their rows, IDs and history: they are renamed
-- to the shared tables and stay readable under their earlier names as views.

ALTER TABLE github_remediations RENAME TO remediation_tasks;
ALTER TABLE github_remediation_history RENAME TO remediation_task_history;
ALTER TABLE github_remediation_assignment_receipts RENAME TO remediation_task_requests;

-- The proof rule below replaces the GitHub-only one. The owner key stays: an owner who
-- leaves the workspace is cleared, and reads flag any task without an operator owner.
DO $$
DECLARE name text;
BEGIN
    FOR name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'remediation_tasks'::regclass AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%proof_run_id IS NULL%'
    LOOP
        EXECUTE format('ALTER TABLE remediation_tasks DROP CONSTRAINT %I', name);
    END LOOP;
    FOR name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'remediation_task_history'::regclass AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%verified%'
    LOOP
        EXECUTE format('ALTER TABLE remediation_task_history DROP CONSTRAINT %I', name);
    END LOOP;
END $$;

-- A task belongs to its subject, named by a source kind and a source ID:
--   github_scheduled_check  the failing scheduled check (earlier GitHub tasks);
--   connector_check         the rule and target of a connector check, as a JSON array of
--                           provider, rule and target; failure_check_id is the failure that opened it;
--   review_disposition      the check an auditor noted an exception on (failure_check_id stays
--                           empty: a connector task may already name that check);
--   external_finding        a tester's finding.
-- Other modules add their kind here and open tasks through remediation_tasks::store::open.
-- Automated sources close by a later complete passing run (derived on read for connector
-- checks, recorded for GitHub scheduled checks); the others close when an operator records
-- the fix with an evidence document.
ALTER TABLE remediation_tasks
    ADD COLUMN source_kind text,
    ADD COLUMN source_id text,
    ADD COLUMN fix_document_id bigint,
    ADD COLUMN fix_document_version integer,
    ALTER COLUMN failure_run_id DROP NOT NULL,
    ALTER COLUMN failure_check_id DROP NOT NULL,
    ADD COLUMN due_on date CHECK (due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    ADD FOREIGN KEY (workspace_id, failure_check_id) REFERENCES checks (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, proof_check_id) REFERENCES checks (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, fix_document_id, fix_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version);

UPDATE remediation_tasks SET source_kind = 'github_scheduled_check', source_id = failure_check_id;

ALTER TABLE remediation_tasks
    ALTER COLUMN source_kind SET NOT NULL,
    ALTER COLUMN source_id SET NOT NULL,
    ADD CONSTRAINT remediation_tasks_source CHECK (
        (source_kind = 'github_scheduled_check'
         AND failure_run_id IS NOT NULL AND failure_check_id IS NOT NULL AND source_id = failure_check_id)
        OR
        (source_kind = 'connector_check'
         AND failure_run_id IS NULL AND failure_check_id IS NOT NULL AND due_on IS NOT NULL)
        OR
        (source_kind = 'review_disposition'
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
        OR
        (source_kind = 'external_finding'
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
    ),
    -- GitHub tasks record the scheduled run that proved them; connector tasks are closed by
    -- their proving run on read and record nothing; other sources record the fix evidence.
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL
         AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    );

CREATE INDEX remediation_tasks_subject ON remediation_tasks (workspace_id, source_kind, source_id);

-- GitHub tasks are still written through the earlier view, which has no source columns.
ALTER TABLE remediation_tasks ALTER COLUMN source_kind SET DEFAULT 'github_scheduled_check';
CREATE FUNCTION remediation_tasks_github_source() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.source_kind = 'github_scheduled_check' THEN
        NEW.source_id := NEW.failure_check_id;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER remediation_tasks_github_source BEFORE INSERT ON remediation_tasks
    FOR EACH ROW EXECUTE FUNCTION remediation_tasks_github_source();
CREATE INDEX remediation_tasks_open_due
    ON remediation_tasks (workspace_id, due_on) WHERE verified_at IS NULL;

ALTER TABLE remediation_task_history
    ADD COLUMN fix_document_id bigint,
    ADD COLUMN fix_document_version integer,
    ADD FOREIGN KEY (workspace_id, proof_check_id) REFERENCES checks (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, fix_document_id, fix_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    ADD CONSTRAINT remediation_task_history_kind CHECK (
        (kind = 'assigned' AND owner_member_id IS NOT NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NULL)
        OR
        (kind = 'verified' AND owner_member_id IS NULL
         AND ((proof_check_id IS NOT NULL) <> (fix_document_id IS NOT NULL))
         AND (fix_document_id IS NULL) = (fix_document_version IS NULL))
    );

CREATE VIEW github_remediations AS
    SELECT workspace_id, id, failure_run_id, failure_check_id, owner_member_id, opened_by, opened_at,
           assigned_by, assigned_at, proof_run_id, proof_check_id, verified_by, verified_at
    FROM remediation_tasks
    WHERE failure_run_id IS NOT NULL
    WITH CASCADED CHECK OPTION;

CREATE VIEW github_remediation_history AS
    SELECT id, workspace_id, task_id, kind, actor_member_id, owner_member_id, proof_run_id,
           proof_check_id, recorded_at
    FROM remediation_task_history;

CREATE VIEW github_remediation_assignment_receipts AS
    SELECT workspace_id, actor_member_id, request_id, task_id, owner_member_id
    FROM remediation_task_requests;

-- An exception may name the risk it accepts. A renewal is a new proposal that names the
-- exception it renews; the earlier one and its decision stay unchanged.
ALTER TABLE check_exception_proposals
    ADD COLUMN risk_id bigint,
    ADD COLUMN renews_exception_id bigint,
    ADD FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, check_id, renews_exception_id)
        REFERENCES check_exception_proposals (workspace_id, check_id, id),
    ADD CONSTRAINT check_exception_renewed_once UNIQUE (workspace_id, check_id, renews_exception_id);

DO $$
DECLARE name text;
BEGIN
    SELECT conname INTO STRICT name FROM pg_constraint
    WHERE conrelid = 'check_exception_proposals'::regclass AND contype = 'u'
      AND pg_get_constraintdef(oid) = 'UNIQUE (workspace_id, check_id, evidence_revision_digest)';
    EXECUTE format('ALTER TABLE check_exception_proposals DROP CONSTRAINT %I', name);
END $$;
CREATE UNIQUE INDEX check_exception_first_per_revision
    ON check_exception_proposals (workspace_id, check_id, evidence_revision_digest)
    WHERE renews_exception_id IS NULL;
CREATE INDEX check_exception_proposals_expiry
    ON check_exception_proposals (workspace_id, expires_at);

-- The one proof rule for connector checks: a later run of the same rule and target that
-- collected everything it asked for and passed. An incomplete run or a later run that still
-- fails never proves a fix.
CREATE FUNCTION connector_check_proves(workspace text, failure_check text, proof_check text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM connector_check_records failure_record
        JOIN checks failure ON (failure.workspace_id, failure.id) = (failure_record.workspace_id, failure_record.check_id)
        JOIN connector_check_records proof_record
          ON (proof_record.workspace_id, proof_record.provider, proof_record.rule_id, proof_record.target_id)
           = (failure_record.workspace_id, failure_record.provider, failure_record.rule_id, failure_record.target_id)
        JOIN checks proof ON (proof.workspace_id, proof.id) = (proof_record.workspace_id, proof_record.check_id)
        WHERE failure_record.workspace_id = workspace AND failure_record.check_id = failure_check
          AND proof_record.check_id = proof_check
          AND proof_record.coverage = 'complete' AND proof.status = 'passed'
          AND proof.checked_at > failure.checked_at
    )
$$;

-- The first check that proves a failed connector check fixed; null while none does. A task
-- opened by the failure closes there; a failure of the same subject after it is a new task.
CREATE FUNCTION connector_check_fixed_by(workspace text, failure_check text)
RETURNS text LANGUAGE sql STABLE AS $$
    SELECT later.check_id
    FROM connector_check_records failure_record
    JOIN connector_check_records later
      ON (later.workspace_id, later.provider, later.rule_id, later.target_id)
       = (failure_record.workspace_id, failure_record.provider, failure_record.rule_id, failure_record.target_id)
    JOIN checks proof ON (proof.workspace_id, proof.id) = (later.workspace_id, later.check_id)
    WHERE failure_record.workspace_id = workspace AND failure_record.check_id = failure_check
      AND connector_check_proves(workspace, failure_check, later.check_id)
    ORDER BY proof.checked_at, proof.id
    LIMIT 1
$$;

CREATE INDEX connector_check_records_subject
    ON connector_check_records (workspace_id, provider, rule_id, target_id);

-- The subject of a connector check: its provider, rule and target as a JSON array.
CREATE FUNCTION connector_check_subject(workspace text, check_id text)
RETURNS text LANGUAGE sql STABLE AS $$
    SELECT jsonb_build_array(record.provider, record.rule_id, record.target_id)::text
    FROM connector_check_records record
    WHERE record.workspace_id = workspace AND record.check_id = connector_check_subject.check_id
$$;
