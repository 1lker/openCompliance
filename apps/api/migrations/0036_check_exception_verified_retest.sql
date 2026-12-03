ALTER TABLE check_exception_proposals ADD UNIQUE (workspace_id, check_id, id, evidence_revision_digest);
ALTER TABLE github_remediations ADD UNIQUE (workspace_id, id, failure_check_id, proof_run_id, proof_check_id);

CREATE TABLE check_exception_retests (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    exception_id bigint NOT NULL,
    evidence_revision_digest text NOT NULL,
    remediation_id bigint NOT NULL,
    proof_run_id bigint NOT NULL,
    proof_check_id text NOT NULL,
    proof_evidence_revision_digest text NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, check_id, exception_id),
    UNIQUE (workspace_id, check_id, linked_by_member_id, request_id),
    FOREIGN KEY (workspace_id, check_id, exception_id, evidence_revision_digest)
        REFERENCES check_exception_proposals (workspace_id, check_id, id, evidence_revision_digest),
    FOREIGN KEY (workspace_id, remediation_id, check_id, proof_run_id, proof_check_id)
        REFERENCES github_remediations (workspace_id, id, failure_check_id, proof_run_id, proof_check_id),
    FOREIGN KEY (workspace_id, proof_check_id, proof_evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);

CREATE INDEX check_exception_retests_proof_receipt
    ON check_exception_retests (workspace_id, proof_check_id, proof_evidence_revision_digest);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out',
    'evidence_read', 'evidence_exported', 'oidc_identity_linked',
    'github_evidence_captured', 'github_window_collected', 'github_schedule_configured',
    'github_remediation_assigned', 'github_remediation_verified',
    'review_read', 'review_disposition_recorded', 'review_follow_up_opened',
    'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded',
    'audit_engagement_read', 'audit_engagement_created', 'audit_engagement_revoked',
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded',
    'audit_handoff_exported', 'audit_manual_evidence_read',
    'control_created', 'control_revised', 'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected', 'check_exception_retest_linked'
));


ALTER TABLE access_events DROP CONSTRAINT access_events_check_exception_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_check_exception_target_check CHECK (
    kind NOT IN ('check_exception_proposed', 'check_exception_approved', 'check_exception_rejected', 'check_exception_retest_linked')
    OR (check_id IS NOT NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
        AND audit_item_id IS NULL AND control_id IS NULL AND control_revision IS NULL
        AND applicability_statement_id IS NULL)
);
