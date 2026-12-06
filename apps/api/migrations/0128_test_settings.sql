-- Test settings: the parameters an operator sets for a test on its own page, such as the
-- remediation time of an alert test or the accounts a test leaves out. A parameter without a row
-- reads as its published default, or as unset; an empty list is "none", a value the operator
-- confirmed. A run records the values it judged with in its check record, so a change applies
-- from the next run only.
CREATE TABLE test_settings (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    rule_id text NOT NULL CHECK (rule_id <> ''),
    parameter text NOT NULL CHECK (parameter ~ '^[a-z][a-z0-9_]*$'),
    value jsonb NOT NULL CHECK (jsonb_typeof(value) = 'object' AND value ? 'kind'),
    set_by_member_id text NOT NULL,
    set_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, rule_id, parameter)
);

-- Activity records every change with the state before and after it.
ALTER TABLE access_events
    ADD COLUMN test_rule_id text,
    ADD COLUMN test_setting text,
    ADD COLUMN test_setting_before jsonb,
    ADD COLUMN test_setting_after jsonb;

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
    'custom_rule_created', 'api_token_result_pushed', 'test_setting_changed'));

-- A test setting event names the test, the parameter and both states; no other event does.
ALTER TABLE access_events ADD CONSTRAINT access_events_test_setting_check CHECK (
    CASE WHEN kind = 'test_setting_changed'
        THEN test_rule_id IS NOT NULL AND test_setting IS NOT NULL
            AND test_setting_before IS NOT NULL AND test_setting_after IS NOT NULL
        ELSE test_rule_id IS NULL AND test_setting IS NULL
            AND test_setting_before IS NULL AND test_setting_after IS NULL
    END
);
