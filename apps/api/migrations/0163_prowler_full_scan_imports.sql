-- Full Prowler AWS JSON-OCSF scan imports (IAN-91): workspace import settings, immutable scan
-- history, per-finding records linked 1:1 with IAN-82 checks, expected-scope assessments, and
-- operator-confirmable framework tag suggestions (SOC 2, ISO 27001, GDPR).

CREATE TABLE prowler_import_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    aws_account_id text CHECK (aws_account_id IS NULL OR aws_account_id ~ '^[0-9]{12}$'),
    expected_checks text[] NOT NULL DEFAULT '{}',
    expected_regions text[] NOT NULL DEFAULT '{}',
    expected_services text[] NOT NULL DEFAULT '{}',
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(updated_at))
);

CREATE TABLE prowler_scan_imports (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_sha256 text NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
    source_size_bytes integer NOT NULL CHECK (source_size_bytes BETWEEN 1 AND 8388608),
    file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    scanner_version text NOT NULL CHECK (length(scanner_version) BETWEEN 1 AND 32),
    ocsf_schema_version text NOT NULL CHECK (length(ocsf_schema_version) BETWEEN 1 AND 32),
    account_id text NOT NULL CHECK (account_id ~ '^[0-9]{12}$'),
    account_source text NOT NULL CHECK (account_source IN ('aws_connector', 'prowler_settings')),
    observed_from timestamptz NOT NULL CHECK (isfinite(observed_from)),
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at) AND observed_at >= observed_from),
    finding_count integer NOT NULL CHECK (finding_count > 0),
    passed_count integer NOT NULL CHECK (passed_count >= 0),
    failed_count integer NOT NULL CHECK (failed_count >= 0),
    muted_count integer NOT NULL CHECK (muted_count >= 0),
    insufficient_evidence_count integer NOT NULL CHECK (insufficient_evidence_count >= 0),
    expected_checks text[] NOT NULL DEFAULT '{}',
    expected_regions text[] NOT NULL DEFAULT '{}',
    expected_services text[] NOT NULL DEFAULT '{}',
    imported_by_member_id text NOT NULL,
    imported_at timestamptz NOT NULL CHECK (isfinite(imported_at)),
    CHECK (observed_at <= imported_at),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, source_sha256)
);

CREATE INDEX prowler_scan_imports_observed
    ON prowler_scan_imports (workspace_id, observed_at DESC, id DESC);

CREATE INDEX prowler_scan_imports_sha256
    ON prowler_scan_imports (source_sha256);

CREATE TABLE prowler_scan_findings (
    workspace_id text NOT NULL,
    scan_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    finding_index integer NOT NULL CHECK (finding_index >= 0),
    finding_uid text NOT NULL CHECK (length(finding_uid) BETWEEN 1 AND 2000),
    prowler_check_id text NOT NULL CHECK (length(prowler_check_id) BETWEEN 1 AND 128),
    catalog_rule_id text CHECK (catalog_rule_id IS NULL OR length(catalog_rule_id) BETWEEN 1 AND 126),
    catalog_rule_version text CHECK ((catalog_rule_id IS NULL) = (catalog_rule_version IS NULL)),
    region text NOT NULL CHECK (length(region) BETWEEN 1 AND 64),
    service text NOT NULL CHECK (length(service) BETWEEN 1 AND 64),
    resource_id text NOT NULL CHECK (length(resource_id) BETWEEN 1 AND 2000),
    resource_type text,
    check_title text NOT NULL CHECK (length(check_title) BETWEEN 1 AND 2000),
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
    raw_status_code text NOT NULL CHECK (raw_status_code IN ('PASS', 'FAIL', 'MANUAL', 'MUTED')),
    scanner_suppressed boolean NOT NULL DEFAULT false,
    suppression_note text CHECK (scanner_suppressed = (suppression_note IS NOT NULL)),
    reported_verdict text NOT NULL CHECK (reported_verdict IN ('pass', 'fail', 'insufficient_evidence')),
    CHECK (NOT scanner_suppressed OR reported_verdict = 'fail'),
    check_id text NOT NULL,
    PRIMARY KEY (workspace_id, scan_id, id),
    UNIQUE (workspace_id, scan_id, finding_index),
    UNIQUE (workspace_id, check_id),
    FOREIGN KEY (workspace_id, scan_id) REFERENCES prowler_scan_imports (workspace_id, id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id)
);

CREATE INDEX prowler_scan_findings_subject
    ON prowler_scan_findings (workspace_id, prowler_check_id, region, resource_id, observed_at DESC, scan_id DESC, id DESC);

CREATE INDEX prowler_scan_findings_catalog_rule
    ON prowler_scan_findings (workspace_id, catalog_rule_id)
    WHERE catalog_rule_id IS NOT NULL;

CREATE TABLE prowler_scan_scope_assessments (
    workspace_id text NOT NULL,
    scan_id bigint NOT NULL,
    item_kind text NOT NULL CHECK (item_kind IN ('check', 'region', 'service', 'check_region')),
    item_key text NOT NULL CHECK (length(item_key) BETWEEN 1 AND 200),
    catalog_rule_id text,
    assessment_state text NOT NULL CHECK (assessment_state IN ('assessed', 'not_assessed')),
    verdict text CHECK (verdict IS NULL OR verdict IN ('passed', 'failed', 'insufficient_evidence')),
    CHECK ((assessment_state = 'assessed') = (verdict IS NOT NULL)),
    finding_count integer NOT NULL CHECK (finding_count >= 0),
    passed_count integer NOT NULL CHECK (passed_count >= 0),
    failed_count integer NOT NULL CHECK (failed_count >= 0),
    muted_count integer NOT NULL CHECK (muted_count >= 0),
    insufficient_evidence_count integer NOT NULL CHECK (insufficient_evidence_count >= 0),
    CHECK ((assessment_state = 'not_assessed') = (finding_count = 0)),
    PRIMARY KEY (workspace_id, scan_id, item_kind, item_key),
    FOREIGN KEY (workspace_id, scan_id) REFERENCES prowler_scan_imports (workspace_id, id)
);

CREATE TABLE prowler_framework_tag_suggestions (
    workspace_id text NOT NULL,
    scan_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    prowler_check_ids text[] NOT NULL CHECK (cardinality(prowler_check_ids) > 0),
    framework text NOT NULL CHECK (framework IN ('soc2', 'iso27001', 'gdpr')),
    source_framework_key text NOT NULL CHECK (length(source_framework_key) BETWEEN 1 AND 64),
    source_requirement_code text NOT NULL CHECK (length(source_requirement_code) BETWEEN 1 AND 128),
    suggested_pack_framework text NOT NULL CHECK (suggested_pack_framework <> ''),
    suggested_pack_edition text NOT NULL CHECK (suggested_pack_edition <> ''),
    suggested_requirement_identifier text NOT NULL CHECK (suggested_requirement_identifier <> ''),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'dismissed')),
    confirmed_control_id bigint,
    confirmed_control_revision integer CHECK (confirmed_control_revision IS NULL OR confirmed_control_revision > 0),
    confirmed_requirement_id bigint,
    decided_by_member_id text,
    decided_at timestamptz CHECK (decided_at IS NULL OR isfinite(decided_at)),
    decision_request_id text,
    CHECK (
        (status = 'pending' AND decided_by_member_id IS NULL AND decided_at IS NULL AND decision_request_id IS NULL)
        OR (status IN ('confirmed', 'dismissed') AND decided_by_member_id IS NOT NULL AND decided_at IS NOT NULL AND decision_request_id IS NOT NULL)
    ),
    CHECK (
        (status = 'confirmed' AND confirmed_control_id IS NOT NULL AND confirmed_control_revision IS NOT NULL AND confirmed_requirement_id IS NOT NULL)
        OR (status IN ('pending', 'dismissed') AND confirmed_control_id IS NULL AND confirmed_control_revision IS NULL AND confirmed_requirement_id IS NULL)
    ),
    PRIMARY KEY (workspace_id, scan_id, id),
    UNIQUE (workspace_id, scan_id, framework, suggested_requirement_identifier),
    FOREIGN KEY (workspace_id, scan_id) REFERENCES prowler_scan_imports (workspace_id, id),
    FOREIGN KEY (workspace_id, confirmed_control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, confirmed_requirement_id) REFERENCES framework_pack_requirements (workspace_id, id)
);

-- Restate access_events_kind_check (from 0162) with every kind on main plus full Prowler scan
-- import events.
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
    'prowler_framework_suggestion_decided', 'prowler_scan_source_downloaded'));
