-- Bulk actions from the evidence register. One row per batch keeps the request ID the client
-- sent, a digest of what it asked for and the answer it got, so an exact retry gets the same
-- answer and a reused request ID with other content is refused.
CREATE TABLE control_evidence_request_batches (
    workspace_id text NOT NULL,
    member_id text NOT NULL,
    request_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('reassign', 'due_date')),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    result jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, member_id, request_id)
);

-- Every change of a request's due date, with who changed it, when and why. The request keeps
-- only its current due date.
CREATE TABLE control_evidence_request_due_changes (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    from_due_on date NOT NULL,
    to_due_on date NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    changed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    changed_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, evidence_request_id, id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id),
    CHECK (from_due_on <> to_due_on)
);

CREATE INDEX control_evidence_requests_register
    ON control_evidence_requests (workspace_id, due_on, control_id, id);

-- Evidence added to an engagement after it was created is logged with the member who added it,
-- and a due date change with the member who made it and the change itself.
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
    'policy_acknowledgement_assigned', 'policy_acknowledged', 'member_added', 'member_role_changed',
    'example_role_switched', 'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected',
    'connector_reconnected', 'audit_reviewer_invited', 'audit_reviewer_removed',
    'audit_engagement_released', 'audit_access_extended', 'audit_engagement_completed',
    'audit_engagement_reopened', 'external_report_file_downloaded', 'audit_vendor_read',
    'audit_vendor_revisions_read', 'handoff_signing_key_created', 'handoff_signing_key_rotated',
    'github_repository_selected', 'github_repository_out_of_scope', 'google_workspace_consented',
    'google_workspace_collected', 'google_workspace_disconnected', 'google_schedule_configured',
    'google_roster_changed', 'google_cloud_schedule_configured', 'email_domain_added',
    'email_domain_removed', 'email_domain_schedule_changed', 'audit_engagement_assurance_set',
    'azure_schedule_configured', 'policy_control_linked', 'policy_control_unlinked',
    'aws_schedule_configured', 'entra_schedule_configured', 'okta_collected', 'okta_roster_changed',
    'okta_schedule_configured', 'api_token_created', 'api_token_revoked', 'api_token_refused',
    'api_token_status_read', 'rippling_collected', 'rippling_schedule_configured',
    'audit_engagement_evidence_added', 'control_evidence_request_due_date_changed'
));

ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
    CASE WHEN kind IN ('control_created', 'control_revised', 'control_evidence_attached',
                      'control_manual_evidence_recorded', 'control_evidence_requested', 'control_evidence_submitted',
                      'control_evidence_submission_reviewed', 'control_evidence_request_reassigned')
    THEN control_id IS NOT NULL
         AND control_revision IS NOT NULL AND control_revision > 0
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND applicability_statement_id IS NULL
    WHEN kind = 'control_evidence_request_due_date_changed'
    THEN control_id IS NOT NULL
         AND control_revision IS NOT NULL AND control_revision > 0
         AND audit_item_id IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
         AND applicability_statement_id IS NULL
    WHEN kind IN ('policy_control_linked', 'policy_control_unlinked')
    THEN control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
    ELSE control_id IS NULL AND control_revision IS NULL
    END
);
