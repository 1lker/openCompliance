-- Heroku (IAN-396), Render (IAN-397), DigitalOcean (IAN-398) and MongoDB Atlas (IAN-399)
-- join the providers connector checks, connection health and the inventory can name.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws',
        'entra', 'okta', 'rippling', 'jumpcloud',
        'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas'
    ));
ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws',
        'entra', 'okta', 'rippling', 'jumpcloud',
        'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas'
    ));
ALTER TABLE connector_inventory DROP CONSTRAINT connector_inventory_provider_check;
ALTER TABLE connector_inventory ADD CONSTRAINT connector_inventory_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'azure', 'aws', 'entra', 'okta', 'rippling',
        'jumpcloud', 'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas'
    ));

-- =============================================================================
-- Heroku (IAN-396)
-- =============================================================================
CREATE SEQUENCE heroku_connection_fence;
CREATE TABLE heroku_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    target_name text NOT NULL CHECK (length(target_name) BETWEEN 1 AND 256),
    plan text NOT NULL DEFAULT 'unknown' CHECK (plan IN ('personal', 'teams', 'enterprise', 'unknown')),
    sealed_token bytea NOT NULL,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config_json) = 'object'),
    claim_fence bigint NOT NULL DEFAULT nextval('heroku_connection_fence'),
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE heroku_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0,
    updated_by_member_id text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL)
       AND (interval_hours IS NULL) = (updated_by_member_id IS NULL)),
    CHECK (interval_hours IS NOT NULL OR NOT enabled)
);

CREATE TABLE heroku_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text CHECK (failure IS NULL OR failure IN ('token_unreadable', 'token_refused', 'no_scope', 'unavailable')),
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX heroku_runs_latest ON heroku_runs (workspace_id, id DESC);

-- =============================================================================
-- Render (IAN-397)
-- =============================================================================
CREATE SEQUENCE render_connection_fence;
CREATE TABLE render_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    target_name text NOT NULL CHECK (length(target_name) BETWEEN 1 AND 256),
    plan text NOT NULL DEFAULT 'unknown' CHECK (plan IN ('hobby', 'pro', 'scale', 'enterprise', 'unknown')),
    sealed_token bytea NOT NULL,
    org_id text CHECK (org_id IS NULL OR org_id <> ''),
    sealed_org_audit_token bytea,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config_json) = 'object'),
    claim_fence bigint NOT NULL DEFAULT nextval('render_connection_fence'),
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((org_id IS NULL) = (sealed_org_audit_token IS NULL))
);

CREATE TABLE render_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0,
    updated_by_member_id text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL)
       AND (interval_hours IS NULL) = (updated_by_member_id IS NULL)),
    CHECK (interval_hours IS NOT NULL OR NOT enabled)
);

CREATE TABLE render_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text CHECK (failure IS NULL OR failure IN ('token_unreadable', 'token_refused', 'no_scope', 'unavailable')),
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX render_runs_latest ON render_runs (workspace_id, id DESC);

-- =============================================================================
-- DigitalOcean (IAN-398)
-- =============================================================================
CREATE SEQUENCE digitalocean_connection_fence;
CREATE TABLE digitalocean_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    target_name text NOT NULL CHECK (length(target_name) BETWEEN 1 AND 256),
    plan text NOT NULL DEFAULT 'standard' CHECK (plan IN ('standard', 'cspm_basic', 'unknown')),
    sealed_token bytea NOT NULL,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config_json) = 'object'),
    claim_fence bigint NOT NULL DEFAULT nextval('digitalocean_connection_fence'),
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE digitalocean_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0,
    updated_by_member_id text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL)
       AND (interval_hours IS NULL) = (updated_by_member_id IS NULL)),
    CHECK (interval_hours IS NOT NULL OR NOT enabled)
);

CREATE TABLE digitalocean_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text CHECK (failure IS NULL OR failure IN ('token_unreadable', 'token_refused', 'no_scope', 'unavailable')),
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX digitalocean_runs_latest ON digitalocean_runs (workspace_id, id DESC);

-- =============================================================================
-- MongoDB Atlas (IAN-399)
-- =============================================================================
CREATE SEQUENCE mongodb_atlas_connection_fence;
CREATE TABLE mongodb_atlas_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    target_name text NOT NULL CHECK (length(target_name) BETWEEN 1 AND 256),
    client_id text NOT NULL CHECK (client_id <> ''),
    sealed_client_secret bytea NOT NULL,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(config_json) = 'object'),
    claim_fence bigint NOT NULL DEFAULT nextval('mongodb_atlas_connection_fence'),
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE mongodb_atlas_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0,
    updated_by_member_id text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL)
       AND (interval_hours IS NULL) = (updated_by_member_id IS NULL)),
    CHECK (interval_hours IS NOT NULL OR NOT enabled)
);

CREATE TABLE mongodb_atlas_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    target_id text NOT NULL CHECK (target_id <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text CHECK (failure IS NULL OR failure IN ('token_unreadable', 'token_refused', 'no_scope', 'unavailable')),
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL)),
    CHECK (failure IS NULL OR NOT complete)
);
CREATE INDEX mongodb_atlas_runs_latest ON mongodb_atlas_runs (workspace_id, id DESC);

-- Restate access_events_kind_check with every kind on main plus the four connectors' events.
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
    'mongodb_atlas_schedule_configured'));
