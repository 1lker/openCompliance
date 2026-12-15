-- A finding from a vendor review can open a remediation task. No check run can prove such a fix,
-- so the task closes by an operator's recorded decision with a note; every other source keeps
-- closing as before. The finding names its task, and the task's source names the finding. A finding
-- has at most one task, ever: a closed task stays closed and the finding opens no second one.

ALTER TABLE remediation_tasks
    ADD COLUMN closure_note text CHECK (length(closure_note) BETWEEN 1 AND 2000),
    DROP CONSTRAINT remediation_tasks_source,
    ADD CONSTRAINT remediation_tasks_source CHECK (
        (source_kind = 'github_scheduled_check'
         AND failure_run_id IS NOT NULL AND failure_check_id IS NOT NULL AND source_id = failure_check_id)
        OR
        (source_kind = 'connector_check'
         AND failure_run_id IS NULL AND failure_check_id IS NOT NULL AND due_on IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding', 'vendor_finding')
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
    ),
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind = 'vendor_finding'
         AND closure_note IS NOT NULL AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    );

-- A recorded closure names exactly one of the proving run, the fix document or the decision note.
ALTER TABLE remediation_task_history
    ADD COLUMN note text CHECK (length(note) BETWEEN 1 AND 2000),
    DROP CONSTRAINT remediation_task_history_kind,
    ADD CONSTRAINT remediation_task_history_kind CHECK (
        (kind = 'assigned' AND owner_member_id IS NOT NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NULL AND note IS NULL)
        OR
        (kind = 'verified'
         AND (proof_check_id IS NOT NULL)::int + (fix_document_id IS NOT NULL)::int + (note IS NOT NULL)::int = 1
         AND (fix_document_id IS NULL) = (fix_document_version IS NULL))
    );

-- The task opened from the finding; a task belongs to at most one finding.
ALTER TABLE vendor_findings
    ADD COLUMN remediation_task_id bigint,
    ADD FOREIGN KEY (workspace_id, remediation_task_id) REFERENCES remediation_tasks (workspace_id, id);

CREATE UNIQUE INDEX vendor_findings_remediation_task
    ON vendor_findings (workspace_id, remediation_task_id) WHERE remediation_task_id IS NOT NULL;

CREATE UNIQUE INDEX remediation_tasks_one_per_vendor_finding
    ON remediation_tasks (workspace_id, source_id) WHERE source_kind = 'vendor_finding';
