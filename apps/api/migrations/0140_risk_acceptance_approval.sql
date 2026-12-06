-- A risk whose treatment is "accept" is accepted only by an internal approver (the approval
-- capability): a member proposes the acceptance of one risk revision with a reason code, a
-- rationale and a review date, and an approver who neither proposed it nor owns the risk decides
-- it. The proposer or the risk owner may approve alone only with the "no independent approver" mark.
CREATE TABLE program_risk_acceptances (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    -- Revision 1 is held by the risk's original record.
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    reason_code text NOT NULL CHECK (reason_code IN (
        'RESIDUAL_RISK_WITHIN_APPETITE', 'PROPORTIONALITY_COST_VS_IMPACT',
        'SHARED_CLOUD_PLATFORM_LIMITATION', 'INSURED_OR_CONTRACTUALLY_CAPPED')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    review_on date NOT NULL CHECK (review_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    proposed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    proposed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, id),
    UNIQUE (workspace_id, proposed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision)
);

CREATE TABLE program_risk_acceptance_decisions (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    acceptance_id bigint NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    decided_by_member_id text NOT NULL,
    -- The proposer or the risk owner approved without an independent approver; every view and
    -- export shows the mark.
    single_operator boolean NOT NULL DEFAULT false,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, risk_id, acceptance_id),
    UNIQUE (workspace_id, decided_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id, acceptance_id)
        REFERENCES program_risk_acceptances (workspace_id, risk_id, id),
    CHECK (NOT single_operator OR decision = 'approved')
);

-- Risks an operator selected for an audit engagement, each at the revision current when it was
-- added. The engagement's reviewer reads them, with their acceptance, read-only.
CREATE TABLE audit_engagement_risks (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    risk_id bigint NOT NULL,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    PRIMARY KEY (workspace_id, engagement_id, risk_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision)
);

-- Risk acceptance events name the risk and the acceptance, so the activity log reads the proposer
-- and the rule that allowed a decision.
ALTER TABLE access_events
    ADD COLUMN risk_id bigint,
    ADD COLUMN risk_acceptance_id bigint,
    ADD FOREIGN KEY (workspace_id, risk_id, risk_acceptance_id)
        REFERENCES program_risk_acceptances (workspace_id, risk_id, id);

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
    'risk_acceptance_proposed', 'risk_acceptance_approved', 'risk_acceptance_rejected'));

ALTER TABLE access_events ADD CONSTRAINT access_events_risk_acceptance_target_check CHECK (
    (kind IN ('risk_acceptance_proposed', 'risk_acceptance_approved', 'risk_acceptance_rejected'))
        = (risk_id IS NOT NULL AND risk_acceptance_id IS NOT NULL)
    AND (risk_id IS NULL) = (risk_acceptance_id IS NULL)
);
