CREATE TABLE workspace_member_profiles (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    member_id text NOT NULL,
    display_name text CHECK (length(display_name) BETWEEN 1 AND 160),
    contact_email text CHECK (length(contact_email) <= 254 AND position('@' IN contact_email) > 1),
    created_by_member_id text,
    created_at timestamptz,
    deactivated_by_member_id text,
    deactivated_at timestamptz,
    PRIMARY KEY (workspace_id, member_id),
    CHECK (deactivated_by_member_id IS NULL OR deactivated_at IS NOT NULL)
);

CREATE TABLE workspace_member_requests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    actor_member_id text NOT NULL,
    request_id text NOT NULL,
    request jsonb NOT NULL CHECK (jsonb_typeof(request) = 'object'),
    PRIMARY KEY (workspace_id, actor_member_id, request_id)
);

ALTER TABLE access_events
    ADD COLUMN actor_member_id text,
    ADD COLUMN previous_role workspace_role,
    ADD COLUMN role workspace_role,
    ADD CONSTRAINT access_events_role_change_check CHECK (
        CASE WHEN kind = 'member_role_changed'
        THEN actor_member_id IS NOT NULL AND previous_role IS NOT NULL AND role IS NOT NULL AND previous_role <> role
        WHEN kind = 'member_added' THEN actor_member_id IS NOT NULL AND previous_role IS NULL AND role IS NOT NULL
        ELSE previous_role IS NULL
        END
    );

CREATE INDEX access_events_member_sign_in
    ON access_events (workspace_id, member_id, occurred_at DESC) WHERE kind = 'signed_in';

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
    'member_added', 'member_role_changed'
));
