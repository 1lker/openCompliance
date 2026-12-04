-- Google Cloud joins the connector providers. Its tests record into the shared check
-- record; each run, scheduled or started by an operator, is kept here so the connection
-- screen can show it. The operator sets the schedule per workspace on that screen.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud'));

ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud'));

CREATE TABLE google_cloud_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The operator who chose Run now; empty for a scheduled run.
    requested_by_member_id text CHECK (length(requested_by_member_id) BETWEEN 1 AND 128),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    finished_at timestamptz,
    -- Projects the run read, and whether every project and every test read its full scope.
    projects integer CHECK (projects >= 0),
    complete boolean,
    -- Organization scope: the projects the walk listed, when it listed every one of them.
    listed_projects text[],
    -- A run in progress renews this with each project it records; a lease nobody renews is a
    -- run no server instance is working on, and the next run claim closes it.
    lease_expires_at timestamptz NOT NULL,
    CHECK ((finished_at IS NULL) = (complete IS NULL)),
    CHECK ((finished_at IS NULL) = (projects IS NULL))
);
CREATE INDEX google_cloud_runs_latest ON google_cloud_runs (workspace_id, id DESC);

-- The schedule an operator saved on the Google Cloud screen. Nothing runs on a schedule
-- until it is saved; the first scheduled run is one interval after the save.
CREATE TABLE google_cloud_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL,
    next_due_at timestamptz NOT NULL,
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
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
    'google_cloud_schedule_configured'
));
