-- Unattended Google Workspace collection: the refresh token an operator's consent stored, sealed
-- with a key derived from the server encryption secret; the collection schedule; and the
-- operator-confirmed administrator roster that role-assignment discovery is compared with.

CREATE TABLE google_workspace_grants (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    -- Random per consent and bound, with the workspace, into the seal's associated data.
    connection_id text NOT NULL UNIQUE CHECK (connection_id ~ '^[0-9a-f]{64}$'),
    granted_scopes text[] NOT NULL CHECK (cardinality(granted_scopes) > 0),
    sealed_refresh_token bytea NOT NULL,
    consented_by_member_id text NOT NULL,
    consented_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE google_workspace_schedules (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL,
    next_due_at timestamptz NOT NULL,
    lease_expires_at timestamptz,
    claim_fence bigint NOT NULL DEFAULT 0
);

-- The expected administrator population. A row the upgrade seeded from the retired
-- OPEN_COMPLIANCE_GOOGLE_USER_IDS list has no deciding member and no reason.
CREATE TABLE google_admin_roster (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    user_id text NOT NULL CHECK (user_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    decision text NOT NULL CHECK (decision IN ('expected', 'excluded')),
    reason text CHECK (length(reason) > 0),
    decided_by_member_id text,
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, user_id),
    CHECK ((decided_by_member_id IS NULL) = (reason IS NULL)),
    CHECK (decided_by_member_id IS NOT NULL OR decision = 'expected')
);

-- When discovery first saw each administrator. One seen after the first complete discovery
-- is new; one already there is unexpected.
CREATE TABLE google_admin_discoveries (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    user_id text NOT NULL CHECK (user_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    first_seen_at timestamptz NOT NULL,
    PRIMARY KEY (workspace_id, user_id)
);

CREATE TABLE google_roster_state (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    -- When the upgrade seeded the roster from the retired environment list.
    seeded_at timestamptz,
    -- The first and the latest complete discovery, and the administrators the latest one found.
    baseline_at timestamptz,
    discovered_at timestamptz,
    administrators jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(administrators) = 'array'),
    CHECK ((baseline_at IS NULL) = (discovered_at IS NULL))
);

-- Scheduled runs act under the stored grant and have no signed-in member.
ALTER TABLE google_directory_runs
    ALTER COLUMN member_id DROP NOT NULL,
    ADD COLUMN trigger text NOT NULL DEFAULT 'consent' CHECK (trigger IN ('consent', 'schedule')),
    ADD CONSTRAINT google_directory_runs_actor CHECK ((trigger = 'consent') = (member_id IS NOT NULL));

-- A roster difference no operator has decided yet is a reason coverage is not complete.
ALTER TABLE connector_check_records DROP CONSTRAINT connector_check_records_coverage_reasons_check;
ALTER TABLE connector_check_records ADD CHECK (coverage_reasons <@ ARRAY[
    'missing_permission', 'pagination_gap', 'rate_limit', 'source_unavailable', 'out_of_licence',
    'unconfirmed_roster'
]::text[]);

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
    'google_workspace_consented', 'google_workspace_collected', 'google_workspace_disconnected',
    'google_schedule_configured', 'google_roster_changed'
));
