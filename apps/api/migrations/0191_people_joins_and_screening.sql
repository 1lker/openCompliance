-- People joins (IAN-222 & IAN-558): joins the shared HR people roster with structured
-- pre-employment screening imports (CSV or HRIS fields) and training completion records
-- (manual CSV/HRIS exports and KnowBe4 Reporting API snapshots). `people_joins` has no
-- connection or credential of its own, so `connector_inventory_provider_check` is unchanged.

ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws',
        'entra', 'okta', 'rippling', 'jumpcloud',
        'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas',
        'intune', 'jamf_pro', 'kandji',
        'azure_devops', 'bitbucket', 'gitlab',
        'crowdstrike_falcon', 'microsoft_defender_endpoint', 'datadog',
        'knowbe4',
        'onepassword',
        'pagerduty',
        'bamboohr', 'deel',
        'jira', 'linear',
        'snyk',
        'people_joins'
    ));

ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws',
        'entra', 'okta', 'rippling', 'jumpcloud',
        'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas',
        'intune', 'jamf_pro', 'kandji',
        'azure_devops', 'bitbucket', 'gitlab',
        'crowdstrike_falcon', 'microsoft_defender_endpoint', 'datadog',
        'knowbe4',
        'onepassword',
        'pagerduty',
        'bamboohr', 'deel',
        'jira', 'linear',
        'snyk',
        'people_joins'
    ));

-- Monotonic connection generation fence (clock-resolution and backwards-clock-step immune):
-- incremented on each connected -> disconnected transition so disconnected HR/training rows
-- remain intact for legal holds and evidence retention while staying permanently fenced out of
-- active reads after reconnect until a fresh post-reconnect collection run records.
ALTER TABLE connector_inventory
    ADD COLUMN connection_generation bigint NOT NULL DEFAULT 0 CHECK (connection_generation >= 0);

ALTER TABLE hr_rosters
    ADD COLUMN connection_generation bigint NOT NULL DEFAULT 0 CHECK (connection_generation >= 0);

-- Structured pre-employment screening imports (CSV or HRIS fields). Stores only normalized match
-- keys, opaque check IDs, statuses, outcome categories, and completion dates — never raw CSV
-- bytes, screening report files/URLs/contents, or personal PII.
CREATE TABLE people_joins_screening_imports (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_kind text NOT NULL CHECK (source_kind IN ('screening_csv', 'hris_fields')),
    source_name text NOT NULL CHECK (length(trim(source_name)) > 0),
    file_name text CHECK (file_name IS NULL OR length(trim(file_name)) > 0),
    source_sha256 text NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
    complete boolean NOT NULL,
    record_count integer NOT NULL CHECK (record_count >= 0),
    records jsonb NOT NULL CHECK (jsonb_typeof(records) = 'array'),
    imported_by_member_id text NOT NULL CHECK (length(trim(imported_by_member_id)) > 0),
    imported_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    retention_due_at timestamptz,
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX people_joins_screening_imports_retention_due
    ON people_joins_screening_imports (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

-- Structured security awareness training completion imports (KnowBe4 CSV export, HR training CSV,
-- or HRIS fields). Stores only normalized work emails, opaque record IDs, content names,
-- normalized statuses, and completion dates — never raw CSV bytes or extra personal PII.
CREATE TABLE people_joins_training_imports (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_kind text NOT NULL CHECK (source_kind IN ('knowbe4_csv', 'hris_training_csv', 'hris_fields')),
    source_name text NOT NULL CHECK (length(trim(source_name)) > 0),
    file_name text CHECK (file_name IS NULL OR length(trim(file_name)) > 0),
    source_sha256 text NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
    complete boolean NOT NULL,
    record_count integer NOT NULL CHECK (record_count >= 0),
    records jsonb NOT NULL CHECK (jsonb_typeof(records) = 'array'),
    imported_by_member_id text NOT NULL CHECK (length(trim(imported_by_member_id)) > 0),
    imported_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    retention_due_at timestamptz,
    PRIMARY KEY (workspace_id, id)
);
CREATE INDEX people_joins_training_imports_retention_due
    ON people_joins_training_imports (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

-- Shared read-only training completion snapshots published by API training connectors (KnowBe4)
-- and read by `people-joins-training-completed-annually` without cross-connector crate coupling.
CREATE TABLE training_completion_snapshots (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    provider text NOT NULL CHECK (provider IN ('knowbe4')),
    as_of timestamptz NOT NULL,
    complete boolean NOT NULL,
    snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    connection_generation bigint NOT NULL DEFAULT 0 CHECK (connection_generation >= 0),
    retention_due_at timestamptz,
    PRIMARY KEY (workspace_id, provider)
);
CREATE INDEX training_completion_snapshots_retention_due
    ON training_completion_snapshots (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

-- One run of the three people-joins rules: check record IDs and the sanitized receipt that replays
-- offline with zero raw CSV contents, zero screening report contents, and zero personal PII.
CREATE TABLE people_joins_runs (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    requested_by_member_id text NOT NULL CHECK (length(trim(requested_by_member_id)) > 0),
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    background_check_id text CHECK (background_check_id IS NULL OR length(trim(background_check_id)) > 0),
    training_on_hire_check_id text CHECK (training_on_hire_check_id IS NULL OR length(trim(training_on_hire_check_id)) > 0),
    training_annual_check_id text CHECK (training_annual_check_id IS NULL OR length(trim(training_annual_check_id)) > 0),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    PRIMARY KEY (workspace_id, id),
    CHECK (started_at <= finished_at)
);

-- Extend set_evidence_retention_due_at() (from 0178) with PR.10..PR.12 people_records tables
-- while preserving all 12 existing branches verbatim.
CREATE OR REPLACE FUNCTION set_evidence_retention_due_at() RETURNS trigger AS $$
DECLARE
    days integer;
    target_class evidence_retention_class;
    anchor timestamptz;
BEGIN
    target_class := TG_ARGV[0]::evidence_retention_class;
    IF TG_TABLE_NAME = 'checks' THEN
        anchor := NEW.checked_at;
    ELSIF TG_TABLE_NAME = 'azure_devops_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'azure_devops_pr_authors' THEN
        anchor := NEW.updated_at;
    ELSIF TG_TABLE_NAME = 'bitbucket_workspace_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'gitlab_project_identities' THEN
        anchor := NEW.last_seen_at;
    ELSIF TG_TABLE_NAME = 'gitlab_observed_mrs' THEN
        anchor := NEW.updated_at;
    ELSIF TG_TABLE_NAME = 'gitlab_retrospective_approvals' THEN
        anchor := NEW.approved_at;
    ELSIF TG_TABLE_NAME = 'evidence_document_versions' THEN
        anchor := NEW.uploaded_at;
    ELSIF TG_TABLE_NAME = 'workspace_member_profiles' THEN
        anchor := NEW.deactivated_at;
    ELSIF TG_TABLE_NAME = 'google_admin_accounts' THEN
        anchor := NEW.read_at;
    ELSIF TG_TABLE_NAME = 'hr_rosters' THEN
        anchor := NEW.as_of;
    ELSIF TG_TABLE_NAME = 'access_events' THEN
        anchor := NEW.occurred_at;
    ELSIF TG_TABLE_NAME = 'training_completion_snapshots' THEN
        anchor := NEW.as_of;
    ELSIF TG_TABLE_NAME = 'people_joins_screening_imports' THEN
        anchor := NEW.imported_at;
    ELSIF TG_TABLE_NAME = 'people_joins_training_imports' THEN
        anchor := NEW.imported_at;
    END IF;

    IF anchor IS NULL THEN
        NEW.retention_due_at := NULL;
        RETURN NEW;
    END IF;

    PERFORM pg_advisory_xact_lock_shared(
        hashtextextended(
            'evidence-retention-rule:' || NEW.workspace_id || ':' || target_class::text,
            0
        )
    );

    SELECT retention_days INTO days
    FROM evidence_retention_rules
    WHERE workspace_id = NEW.workspace_id AND evidence_class = target_class;

    IF days IS NOT NULL THEN
        NEW.retention_due_at := anchor + make_interval(days => days);
    ELSE
        NEW.retention_due_at := NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER training_completion_snapshots_set_retention_due_at
    BEFORE INSERT OR UPDATE OF as_of ON training_completion_snapshots
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER people_joins_screening_imports_set_retention_due_at
    BEFORE INSERT OR UPDATE OF imported_at ON people_joins_screening_imports
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER people_joins_training_imports_set_retention_due_at
    BEFORE INSERT OR UPDATE OF imported_at ON people_joins_training_imports
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

-- Restate access_events_kind_check (from 0190) with every kind on main plus people-joins import
-- and collection events.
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
    'entra_schedule_configured', 'entra_roster_changed', 'okta_collected', 'okta_roster_changed',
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
    'audit_risk_snapshot_selected', 'audit_risk_snapshot_removed', 'audit_risk_snapshot_read',
    'jira_collected', 'jira_schedule_configured',
    'linear_collected', 'linear_schedule_configured',
    'kandji_collected', 'kandji_schedule_configured',
    'retention_rule_updated', 'retention_run_completed',
    'legal_hold_placed', 'legal_hold_released',
    'evidence_redacted', 'audit_export_restriction_updated',
    'audit_record_withdrawn', 'audit_record_access_denied',
    'dsr_erasure_executed',
    'scope_entry_first_day_corrected',
    'snyk_collected', 'snyk_schedule_configured',
    'people_joins_screening_imported',
    'people_joins_training_imported',
    'people_joins_collected'
));
