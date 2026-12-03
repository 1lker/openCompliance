-- The operator's runtime choices for a connector. Environment settings stay the bootstrap:
-- a provider without a row uses them unchanged. Secret references name where a secret is
-- read from (a file name or path inside the connector secret directory); values are never
-- stored. Disconnecting stops new runs and keeps every earlier run, check and receipt.
CREATE TABLE connector_inventory (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    provider text NOT NULL CHECK (provider IN ('github', 'google_workspace')),
    resources text[] NOT NULL CHECK (cardinality(resources) > 0),
    secret_reference text CHECK (length(secret_reference) > 0),
    previous_secret_reference text CHECK (length(previous_secret_reference) > 0),
    rotated_by_member_id text,
    rotated_at timestamptz,
    disconnected_by_member_id text,
    disconnected_at timestamptz,
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, provider),
    CHECK ((rotated_at IS NULL) = (rotated_by_member_id IS NULL)),
    CHECK (rotated_at IS NOT NULL OR secret_reference IS NULL),
    CHECK (previous_secret_reference IS NULL OR secret_reference IS NOT NULL),
    CHECK ((disconnected_at IS NULL) = (disconnected_by_member_id IS NULL))
);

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
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected', 'check_exception_retest_linked', 'audit_github_window_sample_pinned',
    'control_evidence_requested', 'control_evidence_submitted', 'control_evidence_submission_reviewed',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected'
));
