-- A finding's or a noted exception's task is done in two steps: its assignee records the fix with
-- its evidence document (fixed_by, fixed_at), and a member with program management verifies it
-- (verified_by, verified_at). Only the verification closes the task.
ALTER TABLE remediation_tasks
    ADD COLUMN fixed_by text,
    ADD COLUMN fixed_at timestamptz;

-- A fix recorded before this migration closed its task in the same step, by the member who
-- recorded it: that member and time are the fix, and the task stays closed.
UPDATE remediation_tasks SET fixed_by = verified_by, fixed_at = verified_at
WHERE fix_document_id IS NOT NULL;

-- Restates migration 0106's rule with the two columns: a run or a decision never records a fix,
-- and a fix document's task is verified only after its fix was recorded.
ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        (source_kind IN ('vendor_finding', 'control_review')
         AND closure_note IS NOT NULL AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    );

-- Restates migration 0078's rule with the recorded fix: it names the fix document and nothing else.
ALTER TABLE remediation_task_history
    DROP CONSTRAINT remediation_task_history_kind,
    ADD CONSTRAINT remediation_task_history_kind CHECK (
        (kind = 'assigned' AND owner_member_id IS NOT NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NULL AND note IS NULL)
        OR
        (kind = 'fixed' AND owner_member_id IS NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND note IS NULL)
        OR
        (kind = 'verified'
         AND (proof_check_id IS NOT NULL)::int + (fix_document_id IS NOT NULL)::int + (note IS NOT NULL)::int = 1
         AND (fix_document_id IS NULL) = (fix_document_version IS NULL))
    );
