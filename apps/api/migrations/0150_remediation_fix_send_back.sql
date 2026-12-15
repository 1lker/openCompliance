-- Program management can send a recorded fix back with a reason: the task returns to the assignee
-- as open, while history keeps the returned fix document and the reason it was sent back.
ALTER TABLE remediation_task_history
    DROP CONSTRAINT remediation_task_history_kind,
    ADD CONSTRAINT remediation_task_history_kind CHECK (
        (kind = 'assigned' AND owner_member_id IS NOT NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NULL AND note IS NULL)
        OR
        (kind = 'fixed' AND owner_member_id IS NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND note IS NULL)
        OR
        (kind = 'returned' AND owner_member_id IS NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND note IS NOT NULL)
        OR
        (kind = 'verified'
         AND (proof_check_id IS NOT NULL)::int + (fix_document_id IS NOT NULL)::int + (note IS NOT NULL)::int = 1
         AND (fix_document_id IS NULL) = (fix_document_version IS NULL))
    );
