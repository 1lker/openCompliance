-- Azure DevOps, Bitbucket Cloud and GitLab join the providers a connector check, connection
-- health and the inventory can name.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws',
        'entra', 'okta', 'rippling', 'jumpcloud',
        'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas',
        'intune', 'jamf_pro',
        'azure_devops', 'bitbucket', 'gitlab'
    ));
ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws',
        'entra', 'okta', 'rippling', 'jumpcloud',
        'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas',
        'intune', 'jamf_pro',
        'azure_devops', 'bitbucket', 'gitlab'
    ));
ALTER TABLE connector_inventory DROP CONSTRAINT connector_inventory_provider_check;
ALTER TABLE connector_inventory ADD CONSTRAINT connector_inventory_provider_check
    CHECK (provider IN (
        'github', 'google_workspace', 'google_cloud', 'azure', 'aws', 'entra', 'okta', 'rippling',
        'jumpcloud', 'supabase', 'vercel', 'cloudflare', 'netlify',
        'heroku', 'render', 'digitalocean', 'mongodb_atlas',
        'intune', 'jamf_pro',
        'azure_devops', 'bitbucket', 'gitlab'
    ));

-- Azure DevOps Services connection per workspace: Entra service principal, managed identity,
-- delegated token or PAT (never deprecated ADO OAuth), sealed with the server encryption secret.
CREATE TABLE azure_devops_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    organization text NOT NULL CHECK (btrim(organization) <> ''),
    auth_kind text NOT NULL CHECK (auth_kind IN (
        'entra_client_secret', 'entra_client_certificate', 'entra_managed_identity',
        'pat', 'delegated_token'
    )),
    tenant_id text,
    client_id text,
    sealed_secret bytea,
    api_base_url text,
    token_endpoint_url text,
    auditing_policy_confirmed text CHECK (
        auditing_policy_confirmed IS NULL OR auditing_policy_confirmed = 'off'
    ),
    interval_hours integer CHECK (interval_hours IS NULL OR interval_hours BETWEEN 1 AND 168),
    schedule_enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 1,
    disconnected_at timestamptz,
    disconnected_by_member_id text,
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (
        disconnected_at IS NOT NULL
        OR auth_kind = 'entra_managed_identity'
        OR sealed_secret IS NOT NULL
    ),
    CHECK (interval_hours IS NOT NULL OR NOT schedule_enabled)
);

CREATE TABLE azure_devops_projects (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id text NOT NULL CHECK (btrim(project_id) <> ''),
    name text NOT NULL CHECK (btrim(name) <> ''),
    visibility text,
    state text,
    accessible boolean NOT NULL DEFAULT true,
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, project_id)
);

CREATE TABLE azure_devops_repositories (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id text NOT NULL CHECK (btrim(repository_id) <> ''),
    project_id text NOT NULL CHECK (btrim(project_id) <> ''),
    project_name text NOT NULL CHECK (btrim(project_name) <> ''),
    name text NOT NULL CHECK (btrim(name) <> ''),
    default_branch text,
    production_branch text,
    is_disabled boolean,
    is_fork boolean,
    is_in_maintenance boolean,
    web_url text,
    accessible boolean NOT NULL DEFAULT true,
    decision text CHECK (decision IS NULL OR decision IN ('selected', 'out_of_scope')),
    decided_name text,
    out_of_scope_reason text,
    decided_by_member_id text,
    decided_at timestamptz,
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_id)
);

CREATE TABLE azure_devops_pr_checkpoints (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id text NOT NULL CHECK (btrim(repository_id) <> ''),
    production_branch text NOT NULL CHECK (btrim(production_branch) <> ''),
    checkpoint timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_id)
);

CREATE TABLE azure_devops_open_emergency_prs (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id text NOT NULL CHECK (btrim(repository_id) <> ''),
    pull_request_id bigint NOT NULL CHECK (pull_request_id > 0),
    observed_pr jsonb NOT NULL CHECK (jsonb_typeof(observed_pr) = 'object'),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_id, pull_request_id)
);

CREATE TABLE azure_devops_identities (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    identity_key text NOT NULL CHECK (btrim(identity_key) <> ''),
    identity_id text,
    principal_name text,
    mail_address text,
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, identity_key)
);

CREATE TABLE azure_devops_pr_authors (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id text NOT NULL CHECK (btrim(repository_id) <> ''),
    pull_request_id bigint NOT NULL CHECK (pull_request_id > 0),
    created_by_id text,
    created_by_unique_name text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_id, pull_request_id)
);

CREATE TABLE azure_devops_retrospective_approvals (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_id text NOT NULL CHECK (btrim(repository_id) <> ''),
    pull_request_id bigint NOT NULL CHECK (pull_request_id > 0),
    approver_member_id text NOT NULL,
    approver_ado_id text NOT NULL CHECK (btrim(approver_ado_id) <> ''),
    approver_resolved_id text,
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    PRIMARY KEY (workspace_id, repository_id, pull_request_id)
);

CREATE TABLE azure_devops_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    organization text NOT NULL CHECK (btrim(organization) <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text CHECK (failure IS NULL OR failure IN (
        'credential_unreadable', 'credential_refused', 'missing_permission',
        'rate_limited', 'unavailable'
    )),
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL))
);
CREATE INDEX azure_devops_runs_latest ON azure_devops_runs (workspace_id, id DESC);

-- Bitbucket Cloud connection per workspace: scoped API token sealed with the server encryption
-- secret (never app passwords or admin scopes).
CREATE TABLE bitbucket_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    bb_workspace text NOT NULL CHECK (btrim(bb_workspace) <> ''),
    account_email text,
    sealed_token bytea,
    api_base_url text NOT NULL DEFAULT 'https://api.bitbucket.org',
    interval_hours integer CHECK (interval_hours IS NULL OR interval_hours BETWEEN 1 AND 168),
    schedule_enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 1,
    disconnected_at timestamptz,
    disconnected_by_member_id text,
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (disconnected_at IS NOT NULL OR sealed_token IS NOT NULL),
    CHECK (interval_hours IS NOT NULL OR NOT schedule_enabled)
);

CREATE TABLE bitbucket_repositories (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_uuid text NOT NULL CHECK (btrim(repository_uuid) <> ''),
    slug text NOT NULL CHECK (btrim(slug) <> ''),
    full_name text NOT NULL CHECK (btrim(full_name) <> ''),
    main_branch text,
    production_branch text,
    is_private boolean,
    accessible boolean NOT NULL DEFAULT true,
    decision text CHECK (decision IS NULL OR decision IN ('selected', 'out_of_scope')),
    decided_name text,
    out_of_scope_reason text,
    decided_by_member_id text,
    decided_at timestamptz,
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_uuid)
);

CREATE TABLE bitbucket_pr_checkpoints (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_uuid text NOT NULL CHECK (btrim(repository_uuid) <> ''),
    production_branch text NOT NULL CHECK (btrim(production_branch) <> ''),
    checkpoint timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_uuid)
);

CREATE TABLE bitbucket_open_emergency_prs (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_uuid text NOT NULL CHECK (btrim(repository_uuid) <> ''),
    pull_request_id bigint NOT NULL CHECK (pull_request_id > 0),
    production_branch text NOT NULL CHECK (btrim(production_branch) <> ''),
    observed_pr jsonb NOT NULL CHECK (jsonb_typeof(observed_pr) = 'object'),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_uuid, pull_request_id)
);

CREATE TABLE bitbucket_workspace_identities (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    user_uuid text NOT NULL CHECK (btrim(user_uuid) <> ''),
    account_id text,
    display_name text,
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, user_uuid)
);

CREATE TABLE bitbucket_pr_authors (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_uuid text NOT NULL CHECK (btrim(repository_uuid) <> ''),
    pull_request_id bigint NOT NULL CHECK (pull_request_id > 0),
    author_uuid text NOT NULL CHECK (btrim(author_uuid) <> ''),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, repository_uuid, pull_request_id)
);

CREATE TABLE bitbucket_retrospective_approvals (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    repository_uuid text NOT NULL CHECK (btrim(repository_uuid) <> ''),
    pull_request_id bigint NOT NULL CHECK (pull_request_id > 0),
    approver_member_id text NOT NULL,
    approver_bitbucket_uuid text NOT NULL CHECK (btrim(approver_bitbucket_uuid) <> ''),
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    PRIMARY KEY (workspace_id, repository_uuid, pull_request_id)
);

CREATE TABLE bitbucket_manual_evidence (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    rule_id text NOT NULL CHECK (rule_id IN (
        'bitbucket-production-branch-restricted',
        'bitbucket-approvals-required-to-merge',
        'bitbucket-workspace-2fa-required'
    )),
    target_id text NOT NULL CHECK (btrim(target_id) <> ''),
    target_name text NOT NULL CHECK (btrim(target_name) <> ''),
    production_branch text,
    evidence_document_id bigint,
    evidence_document_version integer CHECK (
        evidence_document_version IS NULL OR evidence_document_version > 0
    ),
    title text NOT NULL CHECK (btrim(title) <> ''),
    evidence_date date NOT NULL,
    custodian_ref text NOT NULL CHECK (btrim(custodian_ref) <> ''),
    digest text NOT NULL CHECK (btrim(digest) <> ''),
    outcome text NOT NULL CHECK (outcome IN ('passed', 'failed', 'insufficient_evidence')),
    notes text,
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((evidence_document_id IS NULL) = (evidence_document_version IS NULL)),
    FOREIGN KEY (workspace_id, evidence_document_id)
        REFERENCES evidence_documents (workspace_id, id),
    FOREIGN KEY (workspace_id, evidence_document_id, evidence_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version)
);
CREATE INDEX bitbucket_manual_evidence_latest
    ON bitbucket_manual_evidence (workspace_id, rule_id, target_id, id DESC);

CREATE TABLE bitbucket_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    bb_workspace text NOT NULL CHECK (btrim(bb_workspace) <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text CHECK (failure IS NULL OR failure IN (
        'token_unreadable', 'token_refused', 'scope_denied', 'rate_limited', 'unavailable'
    )),
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL))
);
CREATE INDEX bitbucket_runs_latest ON bitbucket_runs (workspace_id, id DESC);

-- GitLab connection per workspace: project or group access token with read_api sealed with the
-- server encryption secret, optional self-managed base URL and private CA certificate.
CREATE TABLE gitlab_connections (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    base_url text NOT NULL CHECK (btrim(base_url) <> ''),
    ca_cert_pem text,
    sealed_token bytea,
    token_name text,
    token_scopes text[] NOT NULL DEFAULT '{}',
    token_expires_at timestamptz,
    token_expiry_warning_days integer CHECK (
        token_expiry_warning_days IS NULL OR token_expiry_warning_days BETWEEN 0 AND 400
    ),
    interval_hours integer CHECK (interval_hours IS NULL OR interval_hours BETWEEN 1 AND 168),
    schedule_enabled boolean NOT NULL DEFAULT false,
    next_due_at timestamptz,
    lease_until timestamptz,
    claim_fence bigint NOT NULL DEFAULT 1,
    disconnected_at timestamptz,
    disconnected_by_member_id text,
    connected_by_member_id text NOT NULL,
    connected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (disconnected_at IS NOT NULL OR sealed_token IS NOT NULL),
    CHECK (interval_hours IS NOT NULL OR NOT schedule_enabled)
);

CREATE TABLE gitlab_projects (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    path_with_namespace text NOT NULL CHECK (btrim(path_with_namespace) <> ''),
    default_branch text,
    production_branch text,
    accessible boolean NOT NULL DEFAULT true,
    approval_features_available boolean,
    decision text NOT NULL DEFAULT 'undecided' CHECK (
        decision IN ('undecided', 'selected', 'out_of_scope')
    ),
    out_of_scope_reason text,
    decided_by_member_id text,
    decided_at timestamptz,
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, project_id)
);

CREATE TABLE gitlab_collection_checkpoints (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    production_branch text NOT NULL CHECK (btrim(production_branch) <> ''),
    checkpoint timestamptz,
    PRIMARY KEY (workspace_id, project_id)
);

CREATE TABLE gitlab_collection_windows (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    production_branch text NOT NULL CHECK (btrim(production_branch) <> ''),
    window_from timestamptz NOT NULL,
    window_until timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text,
    check_ids text[] NOT NULL DEFAULT '{}',
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK (window_from < window_until)
);
CREATE UNIQUE INDEX gitlab_collection_windows_complete_unique
    ON gitlab_collection_windows (
        workspace_id, project_id, production_branch, window_from, window_until
    )
    WHERE complete;

CREATE TABLE gitlab_open_emergency_mrs (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    merge_request_iid bigint NOT NULL CHECK (merge_request_iid > 0),
    production_branch text NOT NULL CHECK (btrim(production_branch) <> ''),
    observed_mr jsonb NOT NULL CHECK (jsonb_typeof(observed_mr) = 'object'),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, project_id, merge_request_iid)
);

CREATE TABLE gitlab_project_identities (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    username_lower text NOT NULL CHECK (btrim(username_lower) <> ''),
    gitlab_user_id bigint CHECK (gitlab_user_id IS NULL OR gitlab_user_id > 0),
    username text NOT NULL CHECK (btrim(username) <> ''),
    last_seen_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, project_id, username_lower)
);

CREATE TABLE gitlab_observed_mrs (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    merge_request_iid bigint NOT NULL CHECK (merge_request_iid > 0),
    author_user_id bigint CHECK (author_user_id IS NULL OR author_user_id > 0),
    author_username text NOT NULL CHECK (btrim(author_username) <> ''),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, project_id, merge_request_iid)
);

CREATE TABLE gitlab_retrospective_approvals (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    project_id bigint NOT NULL CHECK (project_id > 0),
    merge_request_iid bigint NOT NULL CHECK (merge_request_iid > 0),
    approver_member_id text NOT NULL,
    approver_gitlab_username text NOT NULL CHECK (btrim(approver_gitlab_username) <> ''),
    approver_email text,
    approved_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    PRIMARY KEY (workspace_id, project_id, merge_request_iid)
);

CREATE TABLE gitlab_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    base_url text NOT NULL CHECK (btrim(base_url) <> ''),
    trigger text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
    requested_by_member_id text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    complete boolean NOT NULL,
    failure text,
    checks jsonb NOT NULL CHECK (jsonb_typeof(checks) = 'array'),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    CHECK ((trigger = 'manual') = (requested_by_member_id IS NOT NULL))
);
CREATE INDEX gitlab_runs_latest ON gitlab_runs (workspace_id, id DESC);

-- Restate access_events_kind_check with the full union of kinds on main (from 0161) plus
-- Azure DevOps, Bitbucket Cloud and GitLab connector events.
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
    'gitlab_schedule_configured', 'gitlab_project_decided', 'gitlab_retrospective_approved'));
