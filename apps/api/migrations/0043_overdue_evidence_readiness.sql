CREATE INDEX control_evidence_requests_workspace_due
    ON control_evidence_requests (workspace_id, due_on, id, control_id);

CREATE INDEX control_evidence_requests_assignee_due
    ON control_evidence_requests (workspace_id, assignee_member_id, due_on, id, control_id);
