-- Microsoft Entra ID joins the providers a connector check, connection health and the inventory can name.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_provider_check;
ALTER TABLE connector_check_records ADD CONSTRAINT connector_check_records_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws', 'entra'));
ALTER TABLE connector_health_events DROP CONSTRAINT connector_health_events_provider_check;
ALTER TABLE connector_health_events ADD CONSTRAINT connector_health_events_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'email_domain', 'slack', 'azure', 'aws', 'entra'));
ALTER TABLE connector_inventory DROP CONSTRAINT connector_inventory_provider_check;
ALTER TABLE connector_inventory ADD CONSTRAINT connector_inventory_provider_check
    CHECK (provider IN ('github', 'google_workspace', 'google_cloud', 'azure', 'aws', 'entra'));

-- One run of the Microsoft Entra ID administrator MFA rule over the tenant, scheduled or
-- started by an operator. The evidence holds the outcome per selected account and the role
-- holders that were listed but not evaluated, beside the check it decided; both are empty
-- while the run reads, when the connector was disconnected during the run, and when the check
-- could not be stored.
CREATE TABLE entra_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The tenant the run read: a deployment can be pointed at another tenant between runs.
    tenant_id text NOT NULL
        CHECK (tenant_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    -- The operator who chose Run now; empty for a scheduled run.
    requested_by_member_id text CHECK (length(requested_by_member_id) BETWEEN 1 AND 128),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    finished_at timestamptz,
    -- Whether every part of the tenant was read in full.
    complete boolean,
    evidence jsonb CHECK (evidence IS NULL OR jsonb_typeof(evidence) = 'object'),
    -- The check the run stored; its evidence is the evidence above.
    check_id text,
    -- Why the run got no token, if it got none, so the connection can say why it read nothing.
    sign_in_failure text
        CHECK (sign_in_failure IN ('unreadable', 'not_rsa_key', 'refused', 'unavailable')),
    -- A run in progress renews this once it has read the tenant; a lease nobody renews is a
    -- run no server instance is working on, and the next run claim closes it.
    lease_expires_at timestamptz NOT NULL,
    CHECK ((finished_at IS NULL) = (complete IS NULL)),
    CHECK (finished_at IS NOT NULL OR evidence IS NULL),
    CHECK ((evidence IS NULL) = (check_id IS NULL)),
    CHECK (finished_at IS NOT NULL OR sign_in_failure IS NULL)
);
CREATE INDEX entra_runs_latest ON entra_runs (workspace_id, tenant_id, id DESC);

-- The Microsoft Entra ID schedule of a workspace, set by an operator on the Entra connection
-- screen. No schedule runs until one is saved; nothing turns a saved one off but an operator.
CREATE TABLE entra_check_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL,
    updated_by_member_id text NOT NULL CHECK (length(updated_by_member_id) BETWEEN 1 AND 128),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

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
    'entra_schedule_configured'
));
