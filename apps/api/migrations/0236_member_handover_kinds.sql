-- A member handover also hands over corrective actions and policies (IAN-103). A remediation task's
-- owner change keeps its row in `remediation_task_history`, which has no request ID, so the handover
-- record names that row: the task's history shows the handover beside the owner change.
ALTER TABLE member_handover_items
    DROP CONSTRAINT member_handover_items_item_kind_check,
    ADD CONSTRAINT member_handover_items_item_kind_check CHECK (item_kind IN (
        'control', 'risk', 'evidence_request', 'remediation_task', 'corrective_action', 'policy'
    )),
    ADD COLUMN remediation_history_id bigint;

CREATE INDEX member_handover_items_remediation_history
    ON member_handover_items (workspace_id, remediation_history_id)
    WHERE remediation_history_id IS NOT NULL;
