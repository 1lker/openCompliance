-- Partial indexes supporting per-member My work queue and daily digest scans
-- across vulnerabilities, data subject requests, emergency change records, and
-- real personal data breaches (IAN-482).

CREATE INDEX IF NOT EXISTS vulnerabilities_workspace_owner_open
    ON vulnerabilities (workspace_id, owner_member_id)
    WHERE status IN ('open', 'in_progress', 'accepted');

CREATE INDEX IF NOT EXISTS data_subject_requests_workspace_owner_open
    ON data_subject_requests (workspace_id, owner_member_id)
    WHERE closed_at IS NULL;

CREATE INDEX IF NOT EXISTS change_records_workspace_requester_emergency_pending
    ON change_records (workspace_id, requester_member_id)
    WHERE change_type = 'emergency'
      AND implemented_at IS NOT NULL
      AND approved_at IS NULL
      AND state NOT IN ('rejected', 'closed')
      AND emergency_approval_due_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS incidents_workspace_owner_real_breach
    ON incidents (workspace_id, owner_member_id)
    WHERE NOT is_exercise
      AND kind IN ('personal_data_breach', 'both');
