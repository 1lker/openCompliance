-- Email domains: the domains an operator lists, how often they are checked, and the runs.
-- Results are ordinary connector check records of the provider 'email_domain'.

ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'email_domain'));

ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'email_domain'));

-- Adding, removing and rescheduling a domain are Activity events. The list is every kind on main, plus these.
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
    'email_domain_added', 'email_domain_removed', 'email_domain_schedule_changed'
));

CREATE TABLE email_domains (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    name text NOT NULL CHECK (length(name) BETWEEN 3 AND 253 AND name = lower(name)),
    -- False for a parked domain, which never sends mail.
    sends_mail boolean NOT NULL,
    -- DKIM selectors the domain signs with; DNS cannot list them.
    selectors text[] NOT NULL CHECK (sends_mail OR cardinality(selectors) = 0),
    dnssec text CHECK (dnssec IN ('validated', 'not_signed', 'not_determinable')),
    last_checked_at timestamptz,
    added_by_member_id text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, name)
);

-- One row per workspace holds the run lease and, once the operator saves a schedule, its interval.
-- The interval and the next due time stay null until then, and only a saved schedule is ever due.
CREATE TABLE email_domain_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer CHECK (interval_hours BETWEEN 1 AND 168),
    next_due_at timestamptz CHECK (isfinite(next_due_at)),
    lease_expires_at timestamptz CHECK (lease_expires_at IS NULL OR isfinite(lease_expires_at)),
    claim_fence bigint NOT NULL DEFAULT 0,
    CHECK ((interval_hours IS NULL) = (next_due_at IS NULL))
);

CREATE TABLE email_domain_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    trigger text NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    started_at timestamptz NOT NULL CHECK (isfinite(started_at)),
    finished_at timestamptz NOT NULL CHECK (isfinite(finished_at) AND finished_at >= started_at),
    -- True when every lookup of every domain was answered.
    complete boolean NOT NULL,
    domains integer NOT NULL CHECK (domains >= 0)
);
CREATE INDEX email_domain_runs_latest ON email_domain_runs (workspace_id, id DESC);
