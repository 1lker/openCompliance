ALTER TABLE audit_engagement_feedback
    DROP CONSTRAINT audit_engagement_feedback_check2,
    ADD COLUMN control_id bigint,
    ADD COLUMN manual_evidence_id bigint,
    ADD COLUMN manual_control_revision integer CHECK (manual_control_revision > 0),
    ADD COLUMN manual_document_digest text CHECK (manual_document_digest ~ '^sha256:[0-9a-f]{64}$'),
    ADD CHECK (num_nonnulls(check_id, finding_id, manual_evidence_id) = 1),
    ADD CHECK (num_nonnulls(control_id, manual_evidence_id, manual_control_revision, manual_document_digest) IN (0, 4)),
    ADD CHECK (manual_evidence_id IS NULL OR kind <> 'disposition'),
    ADD FOREIGN KEY (workspace_id, engagement_id, control_id, manual_evidence_id)
        REFERENCES audit_engagement_manual_evidence (workspace_id, engagement_id, control_id, manual_evidence_id);
