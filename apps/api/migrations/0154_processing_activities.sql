-- GDPR Article 30 records of processing activities (controller and processor views),
-- append-only revisions, DPIA screening and DPIA records (Article 35), deterministic
-- point-in-time exports, and selection of exports in audit engagements.

CREATE TYPE processing_activity_role AS ENUM ('controller', 'processor');
CREATE TYPE processing_activity_status AS ENUM ('active', 'retired');
CREATE TYPE processing_legal_basis AS ENUM (
    'consent',
    'contract',
    'legal_obligation',
    'vital_interests',
    'public_task',
    'legitimate_interests'
);
CREATE TYPE processing_activity_change AS ENUM (
    'created',
    'edited',
    'reviewed',
    'owner_changed',
    'review_interval_changed',
    'retired',
    'reactivated'
);
CREATE TYPE dpia_screening_outcome AS ENUM ('not_required', 'required');
CREATE TYPE dpia_decision AS ENUM (
    'approved',
    'approved_with_measures',
    'consult_authority',
    'rejected'
);
CREATE TYPE processing_export_format AS ENUM ('csv', 'json');

CREATE TABLE processing_activities (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE processing_activity_revisions (
    workspace_id text NOT NULL,
    activity_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    change processing_activity_change NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
    purpose text NOT NULL CHECK (length(purpose) BETWEEN 1 AND 2000),
    role processing_activity_role NOT NULL,
    status processing_activity_status NOT NULL,
    legal_basis processing_legal_basis,
    legal_basis_notes text CHECK (length(legal_basis_notes) BETWEEN 1 AND 2000),
    controller_details text CHECK (length(controller_details) BETWEEN 1 AND 2000),
    categories_of_data_subjects text[] NOT NULL DEFAULT '{}',
    categories_of_personal_data text[] NOT NULL DEFAULT '{}',
    special_categories boolean NOT NULL DEFAULT false,
    large_scale boolean NOT NULL DEFAULT false,
    recipients text[] NOT NULL DEFAULT '{}',
    third_country_transfers text CHECK (length(third_country_transfers) BETWEEN 1 AND 2000),
    transfer_safeguard text CHECK (length(transfer_safeguard) BETWEEN 1 AND 2000),
    retention_period text CHECK (length(retention_period) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    review_interval_days integer NOT NULL CHECK (review_interval_days BETWEEN 1 AND 65535),
    last_reviewed_on date CHECK (last_reviewed_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    last_reviewed_at timestamptz,
    review_note text CHECK (length(review_note) BETWEEN 1 AND 2000),
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, activity_id, revision),
    UNIQUE (workspace_id, activity_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, activity_id) REFERENCES processing_activities (workspace_id, id),
    CHECK (transfer_safeguard IS NULL OR third_country_transfers IS NOT NULL),
    CHECK (last_reviewed_on IS NOT NULL OR last_reviewed_at IS NULL)
);

CREATE INDEX processing_activity_revisions_as_of
    ON processing_activity_revisions (workspace_id, activity_id, revised_at DESC, revision DESC);

CREATE VIEW processing_activity_current AS
SELECT DISTINCT ON (workspace_id, activity_id) *
FROM processing_activity_revisions
ORDER BY workspace_id, activity_id, revision DESC;

CREATE TABLE processing_activity_revision_vendors (
    workspace_id text NOT NULL,
    activity_id bigint NOT NULL,
    revision integer NOT NULL,
    vendor_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, activity_id, revision, vendor_id),
    FOREIGN KEY (workspace_id, activity_id, revision)
        REFERENCES processing_activity_revisions (workspace_id, activity_id, revision),
    FOREIGN KEY (workspace_id, vendor_id) REFERENCES vendors (workspace_id, id)
);

CREATE TABLE processing_activity_revision_controls (
    workspace_id text NOT NULL,
    activity_id bigint NOT NULL,
    revision integer NOT NULL,
    control_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, activity_id, revision, control_id),
    FOREIGN KEY (workspace_id, activity_id, revision)
        REFERENCES processing_activity_revisions (workspace_id, activity_id, revision),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);

CREATE TABLE processing_activity_revision_scope_entries (
    workspace_id text NOT NULL,
    activity_id bigint NOT NULL,
    revision integer NOT NULL,
    scope_entry_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, activity_id, revision, scope_entry_id),
    FOREIGN KEY (workspace_id, activity_id, revision)
        REFERENCES processing_activity_revisions (workspace_id, activity_id, revision),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);

CREATE TABLE processing_activity_dpia_screenings (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    activity_id bigint NOT NULL,
    activity_revision integer NOT NULL CHECK (activity_revision > 0),
    answers jsonb NOT NULL,
    outcome dpia_screening_outcome NOT NULL,
    reason text CHECK (length(reason) BETWEEN 1 AND 2000),
    approver_member_id text,
    screened_by_member_id text NOT NULL,
    screened_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, activity_id, screened_by_member_id, request_id),
    FOREIGN KEY (workspace_id, activity_id, activity_revision)
        REFERENCES processing_activity_revisions (workspace_id, activity_id, revision),
    CHECK (approver_member_id IS NULL OR approver_member_id <> screened_by_member_id)
);

CREATE INDEX processing_activity_dpia_screenings_latest
    ON processing_activity_dpia_screenings (workspace_id, activity_id, id DESC);

CREATE TABLE processing_activity_dpias (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    activity_id bigint NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    screening_id bigint NOT NULL,
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 16000),
    necessity_and_proportionality text NOT NULL CHECK (length(necessity_and_proportionality) BETWEEN 1 AND 16000),
    measures text NOT NULL CHECK (length(measures) BETWEEN 1 AND 16000),
    dpo_advice text CHECK (length(dpo_advice) BETWEEN 1 AND 16000),
    decision dpia_decision NOT NULL,
    approver_member_id text NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, activity_id, version),
    UNIQUE (workspace_id, activity_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, activity_id) REFERENCES processing_activities (workspace_id, id),
    FOREIGN KEY (workspace_id, screening_id)
        REFERENCES processing_activity_dpia_screenings (workspace_id, id),
    CHECK (approver_member_id <> recorded_by_member_id)
);

CREATE INDEX processing_activity_dpias_latest
    ON processing_activity_dpias (workspace_id, activity_id, version DESC);

CREATE TABLE processing_activity_dpia_risks (
    workspace_id text NOT NULL,
    dpia_id bigint NOT NULL,
    risk_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, dpia_id, risk_id),
    FOREIGN KEY (workspace_id, dpia_id) REFERENCES processing_activity_dpias (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id)
);

CREATE TABLE processing_activity_exports (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    role processing_activity_role NOT NULL,
    format processing_export_format NOT NULL,
    as_of text CHECK (length(as_of) > 0),
    state_revised_at timestamptz,
    activity_count integer NOT NULL CHECK (activity_count >= 0),
    content_digest text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
    content_bytes bytea NOT NULL,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE audit_engagement_processing_exports (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    export_id bigint NOT NULL,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id, export_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, export_id) REFERENCES processing_activity_exports (workspace_id, id)
);

CREATE INDEX audit_engagement_processing_exports_export
    ON audit_engagement_processing_exports (workspace_id, export_id);

-- Preserve every access_events kind on main and add processing-activity events.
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
    'oidc_policy_invalidated', 'sign_in_throttled',
    'dsr_created', 'dsr_updated', 'dsr_identity_updated', 'dsr_clock_paused',
    'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed', 'dsr_anonymised',
    'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'trust_center_document_published', 'trust_center_document_withdrawn',
    'trust_center_settings_updated',
    'incident_created', 'incident_updated', 'incident_state_changed',
    'incident_timeline_recorded', 'incident_breach_updated', 'incident_closed',
    'incident_engagement_pinned', 'incident_engagement_unpinned', 'audit_incident_read',
    'change_record_created', 'change_record_submitted', 'change_record_approved',
    'change_record_rejected', 'change_record_implemented', 'change_record_closed',
    'change_record_imported', 'change_record_settings_updated', 'api_token_change_recorded',
    'processing_activity_created', 'processing_activity_revised', 'processing_activity_reviewed',
    'processing_dpia_screened', 'processing_dpia_recorded', 'processing_register_exported',
    'audit_processing_export_selected', 'audit_processing_export_removed',
    'audit_processing_export_read'
));

ALTER TABLE access_events ADD CONSTRAINT access_events_audit_processing_export_target_check CHECK (
    kind NOT IN (
        'audit_processing_export_selected',
        'audit_processing_export_removed',
        'audit_processing_export_read'
    )
    OR (audit_engagement_id IS NOT NULL AND audit_item_id IS NOT NULL AND audit_item_id ~ '^[1-9][0-9]*$')
);
