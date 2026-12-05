-- A policy supports the controls it is linked to. Each link keeps the policy and control
-- revisions current when it was recorded; unlinking ends the link and keeps it as history.
CREATE TABLE program_policy_control_links (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    control_id bigint NOT NULL,
    policy_revision integer NOT NULL,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    linked_by_member_id text NOT NULL,
    request_id text NOT NULL,
    unlinked_at timestamptz,
    unlinked_by_member_id text,
    unlink_request_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, linked_by_member_id, request_id, control_id),
    UNIQUE (workspace_id, unlinked_by_member_id, unlink_request_id),
    FOREIGN KEY (workspace_id, policy_id, policy_revision)
        REFERENCES program_policy_revisions (workspace_id, policy_id, revision),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    CHECK (num_nonnulls(unlinked_at, unlinked_by_member_id, unlink_request_id) IN (0, 3)),
    CHECK (unlinked_at >= linked_at)
);

-- At most one current link between a policy and a control.
CREATE UNIQUE INDEX program_policy_control_links_current
    ON program_policy_control_links (workspace_id, policy_id, control_id)
    WHERE unlinked_at IS NULL;

CREATE INDEX program_policy_control_links_control
    ON program_policy_control_links (workspace_id, control_id, id DESC);

CREATE INDEX program_policy_control_links_policy
    ON program_policy_control_links (workspace_id, policy_id, id DESC);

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
    'control_evidence_request_reassigned',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded',
    'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated',
    'github_repository_selected', 'github_repository_out_of_scope',
    'google_workspace_consented', 'google_workspace_collected', 'google_workspace_disconnected',
    'google_schedule_configured', 'google_roster_changed',
    'google_cloud_schedule_configured',
    'email_domain_added', 'email_domain_removed', 'email_domain_schedule_changed',
    'audit_engagement_assurance_set',
    'azure_schedule_configured',
    'policy_control_linked', 'policy_control_unlinked'
));

-- Link and unlink entries name the policy and the policy revision current at the time, and the
-- control with its revision at the time.
ALTER TABLE access_events DROP CONSTRAINT access_events_policy_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
    CASE WHEN kind IN ('policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged')
    THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
    WHEN kind IN ('policy_control_linked', 'policy_control_unlinked')
    THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
         AND applicability_statement_id IS NULL
    ELSE policy_id IS NULL AND policy_revision IS NULL
    END
);

ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
    CASE WHEN kind IN ('control_created', 'control_revised', 'control_evidence_attached',
                      'control_manual_evidence_recorded', 'control_evidence_requested', 'control_evidence_submitted',
                      'control_evidence_submission_reviewed', 'control_evidence_request_reassigned')
    THEN control_id IS NOT NULL
         AND control_revision IS NOT NULL AND control_revision > 0
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND applicability_statement_id IS NULL
    WHEN kind IN ('policy_control_linked', 'policy_control_unlinked')
    THEN control_id IS NOT NULL AND control_revision IS NOT NULL AND control_revision > 0
    ELSE control_id IS NULL AND control_revision IS NULL
    END
);
