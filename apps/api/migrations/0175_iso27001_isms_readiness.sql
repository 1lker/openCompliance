-- ISO 27001 ISMS readiness workspace (IAN-74):
--   - Versioned 93-control Annex A Statement of Applicability (draft -> approved)
--   - Risk assessment extensions (residual ratings, Annex A codes), method settings,
--     treatment plan items, and standalone immutable dated risk assessment snapshots
--   - Clause 6.2 ISMS objectives
--   - Audit engagement selection & reviewer feedback target extensions
--   - Restated access_events_kind_check and access_events_iso27001_target_check

CREATE TYPE iso27001_soa_status AS ENUM ('draft', 'approved');
CREATE TYPE risk_treatment_item_status AS ENUM ('open', 'in_progress', 'completed');
CREATE TYPE isms_objective_status AS ENUM ('active', 'met', 'retired');

-- Extensions to existing risk tables & snapshot view (additive, backward-compatible).
ALTER TABLE program_risks
    ADD COLUMN residual_likelihood risk_level,
    ADD COLUMN residual_impact risk_level,
    ADD COLUMN annex_a_codes text[] NOT NULL DEFAULT '{}' CHECK (cardinality(annex_a_codes) <= 93);

ALTER TABLE program_risk_revisions
    ADD COLUMN residual_likelihood risk_level,
    ADD COLUMN residual_impact risk_level,
    ADD COLUMN annex_a_codes text[] NOT NULL DEFAULT '{}' CHECK (cardinality(annex_a_codes) <= 93);

CREATE OR REPLACE VIEW program_risk_snapshots AS
SELECT workspace_id, id AS risk_id, 1 AS revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale,
       created_at AS revised_at, created_by_member_id AS revised_by_member_id,
       residual_likelihood, residual_impact, annex_a_codes
FROM program_risks
UNION ALL
SELECT workspace_id, risk_id, revision, title, risk_statement, owner_member_id,
       likelihood, impact, treatment_strategy, treatment_rationale, revised_at, revised_by_member_id,
       residual_likelihood, residual_impact, annex_a_codes
FROM program_risk_revisions;

-- A. Versioned 93-control ISO/IEC 27001:2022 Statement of Applicability.
CREATE TABLE iso27001_soa_versions (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    version_number integer NOT NULL CHECK (version_number > 0),
    status iso27001_soa_status NOT NULL DEFAULT 'draft',
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    edition text NOT NULL DEFAULT '2022' CHECK (edition = '2022'),
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(created_at)),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(updated_at)),
    approved_by_member_id text,
    approved_at timestamptz CHECK (approved_at IS NULL OR isfinite(approved_at)),
    approved_request_id text CHECK (approved_request_id IS NULL OR length(approved_request_id) BETWEEN 1 AND 64),
    single_operator boolean NOT NULL DEFAULT false,
    approval_note text CHECK (approval_note IS NULL OR length(approval_note) BETWEEN 1 AND 2000),
    content_digest text CHECK (content_digest IS NULL OR content_digest ~ '^[0-9a-f]{64}$'),
    seeded_from_adopted boolean NOT NULL DEFAULT false,
    copied_from_version_id bigint,
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, version_number),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, copied_from_version_id)
        REFERENCES iso27001_soa_versions (workspace_id, id),
    CHECK (copied_from_version_id IS NULL OR NOT seeded_from_adopted),
    CHECK (
        (status = 'draft'
            AND approved_by_member_id IS NULL
            AND approved_at IS NULL
            AND approved_request_id IS NULL
            AND approval_note IS NULL
            AND content_digest IS NULL
            AND single_operator = false)
        OR (status = 'approved'
            AND approved_by_member_id IS NOT NULL
            AND approved_at IS NOT NULL
            AND approved_request_id IS NOT NULL
            AND content_digest IS NOT NULL)
    )
);

CREATE UNIQUE INDEX iso27001_soa_approval_request
    ON iso27001_soa_versions (workspace_id, approved_by_member_id, approved_request_id)
    WHERE approved_request_id IS NOT NULL;

CREATE UNIQUE INDEX iso27001_soa_one_draft_per_workspace
    ON iso27001_soa_versions (workspace_id)
    WHERE status = 'draft';

-- B. Exactly 93 Annex A rows per ISO 27001 SoA version.
CREATE TABLE iso27001_soa_entries (
    workspace_id text NOT NULL,
    soa_version_id bigint NOT NULL,
    annex_a_code text NOT NULL CHECK (annex_a_code ~ '^A\.[5-8]\.[1-9][0-9]?$'),
    annex_a_title text NOT NULL CHECK (length(annex_a_title) BETWEEN 1 AND 160),
    position integer NOT NULL CHECK (position BETWEEN 1 AND 93),
    applicable boolean NOT NULL DEFAULT true,
    justification text CHECK (justification IS NULL OR length(justification) BETWEEN 1 AND 1000),
    implementation_status statement_implementation_status,
    linked_controls jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(linked_controls) = 'array'),
    suggested_exclusion jsonb
        CHECK (suggested_exclusion IS NULL OR jsonb_typeof(suggested_exclusion) = 'object'),
    PRIMARY KEY (workspace_id, soa_version_id, annex_a_code),
    UNIQUE (workspace_id, soa_version_id, position),
    FOREIGN KEY (workspace_id, soa_version_id)
        REFERENCES iso27001_soa_versions (workspace_id, id)
);

-- C. Per-workspace documented risk assessment criteria & scales (Clause 6.1.2 a).
CREATE TABLE risk_assessment_methods (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    likelihood_low text NOT NULL CHECK (length(likelihood_low) BETWEEN 1 AND 2000),
    likelihood_medium text NOT NULL CHECK (length(likelihood_medium) BETWEEN 1 AND 2000),
    likelihood_high text NOT NULL CHECK (length(likelihood_high) BETWEEN 1 AND 2000),
    impact_low text NOT NULL CHECK (length(impact_low) BETWEEN 1 AND 2000),
    impact_medium text NOT NULL CHECK (length(impact_medium) BETWEEN 1 AND 2000),
    impact_high text NOT NULL CHECK (length(impact_high) BETWEEN 1 AND 2000),
    rating_matrix_note text NOT NULL CHECK (length(rating_matrix_note) BETWEEN 1 AND 2000),
    acceptance_criteria text NOT NULL CHECK (length(acceptance_criteria) BETWEEN 1 AND 2000),
    review_cadence_note text NOT NULL CHECK (length(review_cadence_note) BETWEEN 1 AND 2000),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(updated_at))
);

-- D. Risk treatment plan items with owner, due date, status and optional linked control.
CREATE TABLE program_risk_treatment_items (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text CHECK (description IS NULL OR length(description) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    due_on date NOT NULL CHECK (isfinite(due_on)),
    status risk_treatment_item_status NOT NULL DEFAULT 'open',
    control_id bigint,
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(created_at)),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(updated_at)),
    completed_at timestamptz CHECK (completed_at IS NULL OR isfinite(completed_at)),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK ((status = 'completed') = (completed_at IS NOT NULL)),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);

CREATE INDEX program_risk_treatment_items_risk
    ON program_risk_treatment_items (workspace_id, risk_id, due_on, id);

-- E. Standalone immutable dated risk assessment snapshots.
CREATE TABLE program_risk_assessment_snapshots (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    notes text CHECK (notes IS NULL OR length(notes) BETWEEN 1 AND 2000),
    captured_by_member_id text NOT NULL,
    captured_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(captured_at)),
    captured_on date NOT NULL CHECK (isfinite(captured_on)),
    risk_count integer NOT NULL CHECK (risk_count >= 0),
    method_snapshot jsonb CHECK (method_snapshot IS NULL OR jsonb_typeof(method_snapshot) = 'object'),
    risks_snapshot jsonb NOT NULL CHECK (jsonb_typeof(risks_snapshot) = 'array'),
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, captured_by_member_id, request_id)
);

CREATE INDEX program_risk_assessment_snapshots_captured
    ON program_risk_assessment_snapshots (workspace_id, id DESC);

-- F. Clause 6.2 information security objectives.
CREATE TABLE isms_objectives (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    measurement_method text NOT NULL CHECK (length(measurement_method) BETWEEN 1 AND 2000),
    target_on date NOT NULL CHECK (isfinite(target_on)),
    owner_member_id text NOT NULL,
    status isms_objective_status NOT NULL DEFAULT 'active',
    linked_control_ids bigint[] NOT NULL DEFAULT '{}' CHECK (cardinality(linked_control_ids) <= 30),
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(created_at)),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(updated_at)),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

-- G. Engagement selection tables for approved ISO 27001 SoA versions and frozen risk snapshots.
CREATE TABLE audit_engagement_iso27001_soa (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    soa_version_id bigint NOT NULL,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(selected_at)),
    PRIMARY KEY (workspace_id, engagement_id),
    UNIQUE (workspace_id, engagement_id, soa_version_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, soa_version_id) REFERENCES iso27001_soa_versions (workspace_id, id)
);

CREATE TABLE audit_engagement_risk_snapshots (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    snapshot_id bigint NOT NULL,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(selected_at)),
    PRIMARY KEY (workspace_id, engagement_id, snapshot_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, snapshot_id)
        REFERENCES program_risk_assessment_snapshots (workspace_id, id)
);

-- H. Extend audit_engagement_feedback to support reviewer dispositions & follow-ups on selected
-- ISO 27001 SoA versions and frozen risk snapshots (preserving manual_evidence_id, policy_id,
-- and policy_roster_id mutual exclusion from 0169_policy_distribution_and_audit_evidence).
ALTER TABLE audit_engagement_feedback
    DROP CONSTRAINT audit_engagement_feedback_target_exactly_one,
    ADD COLUMN iso27001_soa_version_id bigint,
    ADD COLUMN risk_snapshot_id bigint,
    ADD CONSTRAINT audit_engagement_feedback_target_exactly_one
        CHECK (num_nonnulls(
            check_id, finding_id, manual_evidence_id, policy_id, policy_roster_id,
            iso27001_soa_version_id, risk_snapshot_id
        ) = 1),
    ADD FOREIGN KEY (workspace_id, engagement_id, iso27001_soa_version_id)
        REFERENCES audit_engagement_iso27001_soa (workspace_id, engagement_id, soa_version_id),
    ADD FOREIGN KEY (workspace_id, engagement_id, risk_snapshot_id)
        REFERENCES audit_engagement_risk_snapshots (workspace_id, engagement_id, snapshot_id);

CREATE INDEX audit_feedback_iso27001_soa
    ON audit_engagement_feedback (workspace_id, engagement_id, iso27001_soa_version_id)
    WHERE iso27001_soa_version_id IS NOT NULL;

CREATE INDEX audit_feedback_risk_snapshot
    ON audit_engagement_feedback (workspace_id, engagement_id, risk_snapshot_id)
    WHERE risk_snapshot_id IS NOT NULL;

-- I. Restate access_events_kind_check with the full union of kinds on origin/main plus ISO 27001
-- ISMS & risk assessment events, and add access_events_iso27001_target_check.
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
    'dsr_created', 'dsr_updated', 'dsr_identity_updated', 'dsr_clock_paused',
    'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed', 'dsr_anonymised',
    'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'trust_center_document_published', 'trust_center_document_withdrawn',
    'trust_center_settings_updated',
    'audit_incident_read', 'incident_breach_updated', 'incident_closed',
    'incident_created', 'incident_engagement_pinned', 'incident_engagement_unpinned',
    'incident_state_changed', 'incident_timeline_recorded', 'incident_updated',
    'change_record_created', 'change_record_submitted', 'change_record_approved',
    'change_record_rejected', 'change_record_implemented', 'change_record_closed',
    'change_record_imported', 'change_record_settings_updated', 'api_token_change_recorded',
    'processing_activity_created', 'processing_activity_revised', 'processing_activity_reviewed',
    'processing_dpia_screened', 'processing_dpia_recorded', 'processing_register_exported',
    'audit_processing_export_selected', 'audit_processing_export_removed',
    'audit_processing_export_read',
    'vulnerability_created', 'vulnerability_updated', 'vulnerability_fixed',
    'vulnerability_reopened', 'vulnerability_acceptance_proposed',
    'vulnerability_acceptance_approved', 'vulnerability_acceptance_rejected',
    'vulnerability_false_positive_proposed', 'vulnerability_false_positive_confirmed',
    'vulnerability_false_positive_rejected', 'vulnerability_policy_updated',
    'vulnerability_imported', 'vulnerability_reviewer_selected',
    'vulnerability_reviewer_unselected',
    'audit_internal_audit_read', 'audit_management_review_read', 'audit_nonconformity_read',
    'governance_cadence_updated', 'internal_audit_created',
    'internal_audit_finding_recorded', 'internal_audit_revised',
    'management_review_completed', 'management_review_created', 'management_review_revised',
    'nonconformity_created', 'nonconformity_effectiveness_reviewed',
    'nonconformity_revised',
    'remediation_closed_without_proof',
    'installation_identity_confirmed', 'restore_drill_recorded',
    'jumpcloud_connected', 'jumpcloud_disconnected', 'jumpcloud_collected',
    'jumpcloud_schedule_configured',
    'supabase_collected', 'supabase_schedule_configured',
    'vercel_collected', 'vercel_schedule_configured',
    'cloudflare_collected', 'cloudflare_schedule_configured',
    'netlify_collected', 'netlify_schedule_configured',
    'heroku_connected', 'heroku_disconnected', 'heroku_collected', 'heroku_schedule_configured',
    'render_connected', 'render_disconnected', 'render_collected', 'render_schedule_configured',
    'digitalocean_connected', 'digitalocean_disconnected', 'digitalocean_collected',
    'digitalocean_schedule_configured',
    'mongodb_atlas_connected', 'mongodb_atlas_disconnected', 'mongodb_atlas_collected',
    'mongodb_atlas_schedule_configured',
    'intune_collected', 'intune_schedule_configured',
    'jamf_pro_collected', 'jamf_pro_schedule_configured',
    'azure_devops_connected', 'azure_devops_disconnected', 'azure_devops_collected',
    'azure_devops_schedule_configured', 'azure_devops_repository_decided',
    'azure_devops_retrospective_approved',
    'bitbucket_connected', 'bitbucket_disconnected', 'bitbucket_collected',
    'bitbucket_schedule_configured', 'bitbucket_repository_decided',
    'bitbucket_retrospective_approved', 'bitbucket_manual_evidence_recorded',
    'gitlab_connected', 'gitlab_disconnected', 'gitlab_collected',
    'gitlab_schedule_configured', 'gitlab_project_decided', 'gitlab_retrospective_approved',
    'prowler_scan_imported', 'prowler_import_settings_updated',
    'prowler_framework_suggestion_decided', 'prowler_scan_source_downloaded',
    'crowdstrike_falcon_collected', 'crowdstrike_falcon_schedule_configured',
    'microsoft_defender_endpoint_collected', 'microsoft_defender_endpoint_schedule_configured',
    'policy_distribution_settings_updated', 'policy_distribution_round_created',
    'policy_acknowledgement_reassigned', 'policy_acknowledgement_reminded',
    'policy_audience_group_updated', 'policy_directory_exclusion_recorded',
    'audit_policy_read', 'audit_policy_roster_read', 'audit_policy_access_denied',
    'datadog_collected', 'datadog_schedule_configured',
    'knowbe4_collected', 'knowbe4_schedule_configured',
    'onepassword_collected', 'onepassword_schedule_configured',
    'pagerduty_collected', 'pagerduty_schedule_configured',
    'bamboohr_collected', 'bamboohr_schedule_configured',
    'deel_collected', 'deel_schedule_configured',
    'iso27001_soa_draft_created', 'iso27001_soa_draft_updated',
    'iso27001_soa_approved', 'iso27001_soa_exported',
    'risk_method_updated', 'risk_treatment_item_created', 'risk_treatment_item_updated',
    'risk_snapshot_created', 'risk_snapshot_exported', 'isms_objective_recorded',
    'audit_iso27001_soa_selected', 'audit_iso27001_soa_removed', 'audit_iso27001_soa_read',
    'audit_risk_snapshot_selected', 'audit_risk_snapshot_removed', 'audit_risk_snapshot_read'
));

ALTER TABLE access_events ADD CONSTRAINT access_events_iso27001_target_check CHECK (
    kind NOT IN (
        'iso27001_soa_draft_created',
        'iso27001_soa_draft_updated',
        'iso27001_soa_approved',
        'iso27001_soa_exported',
        'risk_method_updated',
        'risk_treatment_item_created',
        'risk_treatment_item_updated',
        'risk_snapshot_created',
        'risk_snapshot_exported',
        'isms_objective_recorded',
        'audit_iso27001_soa_selected',
        'audit_iso27001_soa_removed',
        'audit_iso27001_soa_read',
        'audit_risk_snapshot_selected',
        'audit_risk_snapshot_removed',
        'audit_risk_snapshot_read'
    )
    OR (
        check_id IS NULL
        AND external_finding_id IS NULL
        AND control_id IS NULL
        AND control_revision IS NULL
        AND applicability_statement_id IS NULL
        AND policy_id IS NULL
        AND policy_revision IS NULL
        AND document_id IS NULL
        AND document_version IS NULL
        AND (
            (
                kind = 'risk_method_updated'
                AND audit_engagement_id IS NULL
                AND audit_item_id IS NULL
            )
            OR (
                kind IN (
                    'iso27001_soa_draft_created',
                    'iso27001_soa_draft_updated',
                    'iso27001_soa_approved',
                    'iso27001_soa_exported',
                    'risk_treatment_item_created',
                    'risk_treatment_item_updated',
                    'risk_snapshot_created',
                    'risk_snapshot_exported',
                    'isms_objective_recorded'
                )
                AND audit_engagement_id IS NULL
                AND audit_item_id IS NOT NULL
                AND audit_item_id ~ '^[1-9][0-9]*$'
            )
            OR (
                kind IN (
                    'audit_iso27001_soa_selected',
                    'audit_iso27001_soa_removed',
                    'audit_iso27001_soa_read',
                    'audit_risk_snapshot_selected',
                    'audit_risk_snapshot_removed',
                    'audit_risk_snapshot_read'
                )
                AND audit_engagement_id IS NOT NULL
                AND audit_item_id IS NOT NULL
                AND audit_item_id ~ '^[1-9][0-9]*$'
            )
        )
    )
);
