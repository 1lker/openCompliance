-- An engagement states the kind of assurance it gives, the framework pack it is judged against,
-- the program scope it covers and the auditor firm. Point-in-time types (SOC 2 Type 1, ISO/IEC
-- 27001 stage 1) are judged at an as-of date, kept as the one-day period starting on it; period
-- types keep their operating period. Engagements recorded before this migration keep their
-- period and their type is unspecified.
ALTER TABLE audit_engagements
    ADD COLUMN assurance_type text NOT NULL DEFAULT 'unspecified' CHECK (assurance_type IN (
        'unspecified', 'soc2_type1', 'soc2_type2', 'iso27001_stage1', 'iso27001_stage2',
        'iso27001_surveillance', 'gdpr_review'
    )),
    ADD COLUMN as_of_on date,
    ADD COLUMN framework_pack_id bigint,
    ADD COLUMN auditor_firm text CHECK (length(auditor_firm) BETWEEN 1 AND 160),
    ADD FOREIGN KEY (workspace_id, framework_pack_id) REFERENCES framework_packs (workspace_id, id),
    ADD CONSTRAINT audit_engagements_assurance_dates CHECK (
        CASE WHEN assurance_type IN ('soc2_type1', 'iso27001_stage1')
        THEN as_of_on IS NOT NULL AND period_from = as_of_on AND period_until = as_of_on + 1
        ELSE as_of_on IS NULL
        END
    );

-- Program scope entries the engagement covers, from its own workspace only. Closing the
-- engagement records the revision and in-scope stretches of each entry, so its name and dates
-- stay as they were at close.
CREATE TABLE audit_engagement_scope_entries (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    scope_entry_id bigint NOT NULL,
    revision integer CHECK (revision > 0),
    in_scope jsonb CHECK (jsonb_typeof(in_scope) = 'array'),
    PRIMARY KEY (workspace_id, engagement_id, scope_entry_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);

-- Policies selected for the engagement. While it is open, the revisions it pins are those in
-- force on the as-of date or at any time during the operating period, as published so far.
CREATE TABLE audit_engagement_policies (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    policy_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, policy_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id)
);

-- The revisions pinned when the engagement was last closed. They stay fixed while it is closed.
CREATE TABLE audit_engagement_policy_pins (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, policy_id, revision),
    FOREIGN KEY (workspace_id, engagement_id, policy_id)
        REFERENCES audit_engagement_policies (workspace_id, engagement_id, policy_id),
    FOREIGN KEY (workspace_id, policy_id, revision)
        REFERENCES program_policy_publications (workspace_id, policy_id, revision)
);

-- A change to the type, framework pack, scope or auditor firm made after the engagement was
-- released to its audit team: the reason, who made it and when, and the values before and after,
-- each as {assuranceType, frameworkPack, scopeEntries, auditorFirm} with names as they read then.
CREATE TABLE audit_engagement_assurance_changes (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    previous_values jsonb NOT NULL,
    new_values jsonb NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id)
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
    'audit_engagement_assurance_set'
));
