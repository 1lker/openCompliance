-- Trust Center (IAN-15) and read-only subprocessor list (IAN-311):
-- - per-workspace Trust Center display settings and subprocessor list opt-in (OFF by default)
-- - published and withdrawn evidence document disclosures pinned to an exact version and digest
-- - Activity event kinds for Trust Center disclosure decisions

CREATE TABLE trust_center_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    summary text CHECK (length(summary) BETWEEN 1 AND 2000),
    subprocessors_enabled boolean NOT NULL DEFAULT false,
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE trust_center_documents (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id text NOT NULL CHECK (
        length(id) BETWEEN 1 AND 64
        AND id ~ '^[a-z0-9_-]+$'
    ),
    document_id bigint NOT NULL,
    document_version integer NOT NULL CHECK (document_version > 0),
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    public_title text NOT NULL CHECK (length(public_title) BETWEEN 1 AND 160),
    public_summary text CHECK (length(public_summary) BETWEEN 1 AND 2000),
    published_by_member_id text NOT NULL,
    published_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    withdrawn_by_member_id text,
    withdrawn_at timestamptz,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, published_by_member_id, request_id),
    FOREIGN KEY (workspace_id, document_id, document_version, content_digest)
        REFERENCES evidence_document_versions (workspace_id, document_id, version, content_digest),
    CHECK (num_nonnulls(withdrawn_by_member_id, withdrawn_at) IN (0, 2))
);

-- At most one active (non-withdrawn) publication per document version in a workspace.
CREATE UNIQUE INDEX trust_center_documents_active_version
    ON trust_center_documents (workspace_id, document_id, document_version)
    WHERE withdrawn_at IS NULL;

CREATE INDEX trust_center_documents_workspace_order
    ON trust_center_documents (workspace_id, published_at DESC, id DESC);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read',
    'evidence_exported', 'oidc_identity_linked', 'github_evidence_captured',
    'github_window_collected', 'github_schedule_configured', 'github_remediation_assigned',
    'github_remediation_verified', 'review_read', 'review_disposition_recorded',
    'review_follow_up_opened', 'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded',
    'audit_engagement_read', 'audit_engagement_created', 'audit_engagement_revoked',
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded',
    'audit_handoff_exported', 'audit_manual_evidence_read', 'control_created', 'control_revised',
    'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected',
    'check_exception_retest_linked', 'audit_github_window_sample_pinned',
    'control_evidence_requested', 'control_evidence_submitted',
    'control_evidence_submission_reviewed', 'control_evidence_request_reassigned',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged', 'member_added',
    'member_role_changed', 'example_role_switched', 'document_uploaded', 'document_downloaded',
    'document_access_denied', 'check_draft_generated', 'check_draft_edited',
    'check_draft_approved', 'check_draft_dismissed', 'connector_scope_changed',
    'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded', 'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated', 'github_repository_selected',
    'github_repository_out_of_scope', 'google_workspace_consented', 'google_workspace_collected',
    'google_workspace_disconnected', 'google_schedule_configured', 'google_roster_changed',
    'google_cloud_schedule_configured', 'email_domain_added', 'email_domain_removed',
    'email_domain_schedule_changed', 'audit_engagement_assurance_set', 'azure_schedule_configured',
    'policy_control_linked', 'policy_control_unlinked', 'aws_schedule_configured',
    'entra_schedule_configured', 'okta_collected', 'okta_roster_changed',
    'okta_schedule_configured', 'api_token_created', 'api_token_revoked', 'api_token_refused',
    'api_token_status_read', 'rippling_collected', 'rippling_schedule_configured',
    'audit_engagement_evidence_added', 'control_evidence_request_due_date_changed',
    'custom_rule_created', 'api_token_result_pushed', 'test_setting_changed',
    'risk_acceptance_proposed', 'risk_acceptance_approved', 'risk_acceptance_rejected',
    'sign_in_throttled', 'oidc_policy_invalidated',
    'trust_center_document_published', 'trust_center_document_withdrawn',
    'trust_center_settings_updated'));
