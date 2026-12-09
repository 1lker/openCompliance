-- Evidence retention rules, immutable digest tombstones, legal holds, redacted derivatives,
-- engagement restricted export, per-record auditor withdrawal, DSR erasure legal basis, and
-- lifecycle Activity metadata (IAN-75).

CREATE TYPE evidence_retention_class AS ENUM (
    'connector_receipts',
    'uploaded_documents',
    'people_records',
    'activity_log'
);

-- Per-workspace retention rules per evidence class.
-- No default retention periods: rows are absent or retention_days IS NULL until an operator sets them.
CREATE TABLE evidence_retention_rules (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    evidence_class evidence_retention_class NOT NULL,
    retention_days integer CHECK (retention_days IS NULL OR retention_days >= 1),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, evidence_class)
);

-- Immutable verifiable digest tombstones written whenever retention or DSR erasure deletes a record.
-- Never stores deleted file bytes, observation payloads, personal emails, or names.
CREATE TABLE evidence_retention_tombstones (
    id bigint GENERATED ALWAYS AS IDENTITY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    evidence_class evidence_retention_class NOT NULL,
    record_id text NOT NULL CHECK (length(btrim(record_id)) BETWEEN 1 AND 256),
    original_digest text NOT NULL CHECK (original_digest ~ '^sha256:[0-9a-f]{64}$'),
    recorded_at timestamptz NOT NULL,
    retention_due_at timestamptz,
    deleted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    deleted_by_member_id text NOT NULL,
    deletion_trigger text NOT NULL CHECK (deletion_trigger IN ('schedule', 'manual', 'dsr_erasure')),
    deletion_reason text NOT NULL CHECK (length(btrim(deletion_reason)) BETWEEN 1 AND 2000),
    dsr_request_id bigint,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, dsr_request_id)
        REFERENCES data_subject_requests (workspace_id, id)
);
CREATE INDEX evidence_retention_tombstones_order
    ON evidence_retention_tombstones (workspace_id, id DESC);
CREATE INDEX evidence_retention_tombstones_class
    ON evidence_retention_tombstones (workspace_id, evidence_class, id DESC);
-- Non-unique lookup index: re-collected hr_rosters, google_admin_accounts, or re-added member
-- profiles may validly be tombstoned again in a later lifecycle.
CREATE INDEX evidence_retention_tombstones_record
    ON evidence_retention_tombstones (workspace_id, evidence_class, record_id, deleted_at DESC);

-- Legal holds overriding retention until explicitly released with a reason.
CREATE TABLE evidence_legal_holds (
    id bigint GENERATED ALWAYS AS IDENTITY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    evidence_class evidence_retention_class NOT NULL,
    -- NULL means a class-wide legal hold covering all records of evidence_class; non-NULL targets one record_id.
    record_id text CHECK (record_id IS NULL OR length(btrim(record_id)) BETWEEN 1 AND 256),
    title text NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 160),
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 2000),
    placed_by_member_id text NOT NULL,
    placed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    released_by_member_id text,
    released_at timestamptz,
    release_reason text CHECK (release_reason IS NULL OR length(btrim(release_reason)) BETWEEN 1 AND 2000),
    release_request_id text CHECK (release_request_id IS NULL OR length(release_request_id) BETWEEN 1 AND 64),
    release_request_digest bytea CHECK (release_request_digest IS NULL OR octet_length(release_request_digest) = 32),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, placed_by_member_id, request_id),
    CHECK (num_nonnulls(released_by_member_id, released_at, release_reason) IN (0, 3)),
    CHECK ((release_request_id IS NULL) = (release_request_digest IS NULL)),
    CHECK (release_request_id IS NULL OR released_at IS NOT NULL)
);
CREATE INDEX evidence_legal_holds_active
    ON evidence_legal_holds (workspace_id, evidence_class, record_id)
    WHERE released_at IS NULL;
CREATE UNIQUE INDEX evidence_legal_holds_release_request
    ON evidence_legal_holds (workspace_id, released_by_member_id, release_request_id)
    WHERE release_request_id IS NOT NULL;

-- Immutable retention run audit log (counts only; never deleted content).
CREATE TABLE evidence_retention_runs (
    id bigint GENERATED ALWAYS AS IDENTITY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    trigger text NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    actor_member_id text NOT NULL,
    reason text CHECK (reason IS NULL OR length(btrim(reason)) BETWEEN 1 AND 2000),
    started_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    completed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    deleted_count integer NOT NULL CHECK (deleted_count >= 0),
    held_count integer NOT NULL CHECK (held_count >= 0),
    summary jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(summary) = 'object'),
    request_id text CHECK (request_id IS NULL OR length(request_id) BETWEEN 1 AND 64),
    request_digest bytea CHECK (request_digest IS NULL OR octet_length(request_digest) = 32),
    tombstone_ids bigint[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (workspace_id, id),
    CHECK ((trigger = 'manual') = (request_id IS NOT NULL)),
    CHECK ((request_id IS NULL) = (request_digest IS NULL))
);
CREATE INDEX evidence_retention_runs_latest
    ON evidence_retention_runs (workspace_id, id DESC);
CREATE UNIQUE INDEX evidence_retention_runs_request
    ON evidence_retention_runs (workspace_id, actor_member_id, request_id)
    WHERE request_id IS NOT NULL;

-- Immutable redacted derivatives linked to original digests without modifying stored originals.
CREATE TABLE evidence_redactions (
    id bigint GENERATED ALWAYS AS IDENTITY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    target_kind text NOT NULL CHECK (target_kind IN ('document_version', 'check_receipt')),
    document_id bigint,
    document_version integer,
    check_id text,
    evidence_revision_digest text,
    original_digest text NOT NULL CHECK (original_digest ~ '^sha256:[0-9a-f]{64}$'),
    redacted_digest text NOT NULL CHECK (redacted_digest ~ '^sha256:[0-9a-f]{64}$'),
    redacted_content_digest text CHECK (redacted_content_digest ~ '^[0-9a-f]{64}$'),
    redacted_file_name text CHECK (redacted_file_name IS NULL OR length(redacted_file_name) BETWEEN 1 AND 255),
    redacted_content_type text CHECK (redacted_content_type IS NULL OR length(redacted_content_type) BETWEEN 1 AND 255),
    redacted_size_bytes bigint CHECK (redacted_size_bytes IS NULL OR redacted_size_bytes > 0),
    redacted_payload jsonb CHECK (redacted_payload IS NULL OR jsonb_typeof(redacted_payload) = 'object'),
    redacted_fields text[] NOT NULL CHECK (cardinality(redacted_fields) >= 1),
    reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 2000),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    tombstoned_at timestamptz,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (redacted_digest <> original_digest),
    CHECK (
        CASE WHEN target_kind = 'document_version'
        THEN document_id IS NOT NULL AND document_version IS NOT NULL
             AND check_id IS NULL AND evidence_revision_digest IS NULL
             AND redacted_content_digest IS NOT NULL AND redacted_file_name IS NOT NULL
             AND redacted_content_type IS NOT NULL AND redacted_size_bytes IS NOT NULL
             AND redacted_payload IS NULL
             AND redacted_digest = 'sha256:' || redacted_content_digest
        WHEN target_kind = 'check_receipt'
        THEN check_id IS NOT NULL AND evidence_revision_digest IS NOT NULL
             AND document_id IS NULL AND document_version IS NULL
             AND redacted_payload IS NOT NULL
             AND redacted_content_digest IS NULL AND redacted_file_name IS NULL
             AND redacted_content_type IS NULL AND redacted_size_bytes IS NULL
        ELSE false
        END
    ),
    FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);
CREATE INDEX evidence_redactions_document
    ON evidence_redactions (workspace_id, document_id, document_version, id DESC)
    WHERE target_kind = 'document_version' AND tombstoned_at IS NULL;
CREATE INDEX evidence_redactions_check
    ON evidence_redactions (workspace_id, check_id, evidence_revision_digest, id DESC)
    WHERE target_kind = 'check_receipt' AND tombstoned_at IS NULL;

-- Legal basis recorded whenever a DSR erasure request retains a held/required record.
CREATE TABLE dsr_erasure_retained_items (
    id bigint GENERATED ALWAYS AS IDENTITY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    dsr_id bigint NOT NULL,
    evidence_class evidence_retention_class NOT NULL,
    record_id text NOT NULL CHECK (length(btrim(record_id)) BETWEEN 1 AND 256),
    original_digest text NOT NULL CHECK (original_digest ~ '^sha256:[0-9a-f]{64}$'),
    hold_blockers jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(hold_blockers) = 'array'),
    legal_basis text NOT NULL CHECK (length(btrim(legal_basis)) BETWEEN 1 AND 2000),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, dsr_id, evidence_class, record_id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id)
);
CREATE INDEX dsr_erasure_retained_items_dsr
    ON dsr_erasure_retained_items (workspace_id, dsr_id, id DESC);

-- Idempotent replay store for DSR erasure execution requests.
CREATE TABLE dsr_erasure_runs (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    dsr_id bigint NOT NULL,
    actor_member_id text NOT NULL,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    response jsonb NOT NULL CHECK (jsonb_typeof(response) = 'object'),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, dsr_id, actor_member_id, request_id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id)
);

-- 1. Scheduled retention dates & tombstoned markers on the 4 evidence classes
ALTER TABLE checks
    ADD COLUMN retention_due_at timestamptz,
    ADD COLUMN tombstoned_at timestamptz;
CREATE INDEX checks_retention_due
    ON checks (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL AND tombstoned_at IS NULL;

ALTER TABLE github_change_captures
    ADD COLUMN tombstoned_at timestamptz;

ALTER TABLE review_evidence_receipts
    ADD COLUMN tombstoned_at timestamptz;

ALTER TABLE prowler_scan_imports
    ADD COLUMN tombstoned_at timestamptz;

ALTER TABLE azure_devops_identities
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX azure_devops_identities_retention_due
    ON azure_devops_identities (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE azure_devops_pr_authors
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX azure_devops_pr_authors_retention_due
    ON azure_devops_pr_authors (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE bitbucket_workspace_identities
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX bitbucket_workspace_identities_retention_due
    ON bitbucket_workspace_identities (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE gitlab_project_identities
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX gitlab_project_identities_retention_due
    ON gitlab_project_identities (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE gitlab_observed_mrs
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX gitlab_observed_mrs_retention_due
    ON gitlab_observed_mrs (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE gitlab_retrospective_approvals
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX gitlab_retrospective_approvals_retention_due
    ON gitlab_retrospective_approvals (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE evidence_document_versions
    ADD COLUMN retention_due_at timestamptz,
    ADD COLUMN tombstoned_at timestamptz;
CREATE INDEX evidence_document_versions_retention_due
    ON evidence_document_versions (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL AND tombstoned_at IS NULL;
-- Allow re-migration to create a new live document version for the same content digest
-- once an earlier migrated version has been tombstoned by retention or DSR erasure.
DROP INDEX evidence_document_versions_migration_digest;
CREATE UNIQUE INDEX evidence_document_versions_migration_digest
    ON evidence_document_versions (workspace_id, document_id, content_digest)
    WHERE request_id LIKE 'migration:%' AND tombstoned_at IS NULL;

ALTER TABLE workspace_member_profiles
    ADD COLUMN retention_due_at timestamptz,
    ADD COLUMN tombstoned_at timestamptz;
CREATE INDEX workspace_member_profiles_retention_due
    ON workspace_member_profiles (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL AND tombstoned_at IS NULL AND deactivated_at IS NOT NULL;

ALTER TABLE google_admin_accounts
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX google_admin_accounts_retention_due
    ON google_admin_accounts (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE hr_rosters
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX hr_rosters_retention_due
    ON hr_rosters (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

ALTER TABLE access_events
    ADD COLUMN retention_due_at timestamptz;
CREATE INDEX access_events_retention_due
    ON access_events (workspace_id, retention_due_at)
    WHERE retention_due_at IS NOT NULL;

-- 2. Trigger function automatically populating retention_due_at on new/updated records when a class rule is set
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

CREATE TRIGGER checks_set_retention_due_at
    BEFORE INSERT OR UPDATE OF checked_at ON checks
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('connector_receipts');

CREATE TRIGGER azure_devops_identities_set_retention_due_at
    BEFORE INSERT OR UPDATE OF last_seen_at ON azure_devops_identities
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER azure_devops_pr_authors_set_retention_due_at
    BEFORE INSERT OR UPDATE OF updated_at ON azure_devops_pr_authors
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER bitbucket_workspace_identities_set_retention_due_at
    BEFORE INSERT OR UPDATE OF last_seen_at ON bitbucket_workspace_identities
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER gitlab_project_identities_set_retention_due_at
    BEFORE INSERT OR UPDATE OF last_seen_at ON gitlab_project_identities
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER gitlab_observed_mrs_set_retention_due_at
    BEFORE INSERT OR UPDATE OF updated_at ON gitlab_observed_mrs
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER gitlab_retrospective_approvals_set_retention_due_at
    BEFORE INSERT OR UPDATE OF approved_at ON gitlab_retrospective_approvals
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER evidence_document_versions_set_retention_due_at
    BEFORE INSERT ON evidence_document_versions
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('uploaded_documents');

CREATE TRIGGER workspace_member_profiles_set_retention_due_at
    BEFORE INSERT OR UPDATE OF deactivated_at ON workspace_member_profiles
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER google_admin_accounts_set_retention_due_at
    BEFORE INSERT OR UPDATE OF read_at ON google_admin_accounts
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER hr_rosters_set_retention_due_at
    BEFORE INSERT OR UPDATE OF as_of ON hr_rosters
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('people_records');

CREATE TRIGGER access_events_set_retention_due_at
    BEFORE INSERT ON access_events
    FOR EACH ROW EXECUTE FUNCTION set_evidence_retention_due_at('activity_log');

-- 3. Engagement restricted export & per-record withdrawal + redaction binding
ALTER TABLE audit_engagements
    ADD COLUMN restricted_export_classes text[] NOT NULL DEFAULT '{}'
        CHECK (restricted_export_classes <@ ARRAY['document_versions', 'check_receipts']::text[]);

ALTER TABLE audit_engagement_document_versions
    ADD COLUMN withdrawn_reason text
        CHECK (withdrawn_reason IS NULL OR (withdrawn_at IS NOT NULL AND length(btrim(withdrawn_reason)) BETWEEN 1 AND 2000)),
    ADD COLUMN redaction_id bigint,
    ADD FOREIGN KEY (workspace_id, redaction_id) REFERENCES evidence_redactions (workspace_id, id);

ALTER TABLE audit_engagement_checks
    ADD COLUMN withdrawn_by_member_id text,
    ADD COLUMN withdrawn_at timestamptz,
    ADD COLUMN withdrawn_reason text,
    ADD COLUMN withdrawn_request_id text
        CHECK (withdrawn_request_id IS NULL OR length(withdrawn_request_id) BETWEEN 1 AND 64),
    ADD COLUMN withdrawn_request_digest bytea
        CHECK (withdrawn_request_digest IS NULL OR octet_length(withdrawn_request_digest) = 32),
    ADD COLUMN redaction_id bigint,
    ADD CHECK (num_nonnulls(withdrawn_by_member_id, withdrawn_at) IN (0, 2)),
    ADD CHECK (withdrawn_reason IS NULL OR (withdrawn_at IS NOT NULL AND length(btrim(withdrawn_reason)) BETWEEN 1 AND 2000)),
    ADD CHECK ((withdrawn_request_id IS NULL) = (withdrawn_request_digest IS NULL)),
    ADD CHECK (withdrawn_request_id IS NULL OR withdrawn_at IS NOT NULL),
    ADD FOREIGN KEY (workspace_id, redaction_id) REFERENCES evidence_redactions (workspace_id, id);
CREATE UNIQUE INDEX audit_engagement_checks_withdraw_request
    ON audit_engagement_checks (workspace_id, withdrawn_by_member_id, withdrawn_request_id)
    WHERE withdrawn_request_id IS NOT NULL;

ALTER TABLE audit_engagement_reports
    ADD COLUMN withdrawn_by_member_id text,
    ADD COLUMN withdrawn_at timestamptz,
    ADD COLUMN withdrawn_reason text,
    ADD COLUMN withdrawn_request_id text
        CHECK (withdrawn_request_id IS NULL OR length(withdrawn_request_id) BETWEEN 1 AND 64),
    ADD COLUMN withdrawn_request_digest bytea
        CHECK (withdrawn_request_digest IS NULL OR octet_length(withdrawn_request_digest) = 32),
    ADD CHECK (num_nonnulls(withdrawn_by_member_id, withdrawn_at) IN (0, 2)),
    ADD CHECK (withdrawn_reason IS NULL OR (withdrawn_at IS NOT NULL AND length(btrim(withdrawn_reason)) BETWEEN 1 AND 2000)),
    ADD CHECK ((withdrawn_request_id IS NULL) = (withdrawn_request_digest IS NULL)),
    ADD CHECK (withdrawn_request_id IS NULL OR withdrawn_at IS NOT NULL);
CREATE UNIQUE INDEX audit_engagement_reports_withdraw_request
    ON audit_engagement_reports (workspace_id, withdrawn_by_member_id, withdrawn_request_id)
    WHERE withdrawn_request_id IS NOT NULL;

-- 4. Companion table for structured non-sensitive metadata on lifecycle Activity events (never deleted content)
CREATE TABLE evidence_lifecycle_event_details (
    id bigint GENERATED ALWAYS AS IDENTITY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    evidence_class evidence_retention_class,
    target_kind text CHECK (target_kind IS NULL OR target_kind IN (
        'document_version', 'check_receipt', 'external_report', 'retention_rule', 'retention_run',
        'legal_hold', 'engagement', 'dsr_erasure'
    )),
    target_ref text CHECK (target_ref IS NULL OR length(btrim(target_ref)) BETWEEN 1 AND 256),
    reason text CHECK (reason IS NULL OR length(btrim(reason)) BETWEEN 1 AND 2000),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    PRIMARY KEY (workspace_id, id)
);

ALTER TABLE access_events
    ADD COLUMN lifecycle_event_id bigint,
    ADD FOREIGN KEY (workspace_id, lifecycle_event_id)
        REFERENCES evidence_lifecycle_event_details (workspace_id, id);

ALTER TABLE access_events ADD CONSTRAINT access_events_lifecycle_target_check CHECK (
    CASE WHEN kind IN (
        'retention_rule_updated', 'retention_run_completed',
        'legal_hold_placed', 'legal_hold_released',
        'evidence_redacted', 'audit_export_restriction_updated',
        'audit_record_withdrawn', 'audit_record_access_denied',
        'dsr_erasure_executed'
    )
    THEN lifecycle_event_id IS NOT NULL
    ELSE lifecycle_event_id IS NULL
    END
);

-- Restate access_events_kind_check (from 0177) with every kind on main plus evidence retention,
-- legal hold, redaction, restricted export, withdrawal, and DSR erasure lifecycle events.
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
    'audit_risk_snapshot_selected', 'audit_risk_snapshot_removed', 'audit_risk_snapshot_read',
    'jira_collected', 'jira_schedule_configured',
    'linear_collected', 'linear_schedule_configured',
    'kandji_collected', 'kandji_schedule_configured',
    'retention_rule_updated', 'retention_run_completed',
    'legal_hold_placed', 'legal_hold_released',
    'evidence_redacted', 'audit_export_restriction_updated',
    'audit_record_withdrawn', 'audit_record_access_denied',
    'dsr_erasure_executed'
));

-- Restate remediation_tasks_closure (from 0166) with all 5 existing clauses verbatim plus a 6th
-- clause permitting persisted run-proof closure on auto-closed connector_check tasks before
-- retention/DSR deletes connector_check_records.
ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding', 'vendor_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        (source_kind IN ('vendor_finding', 'control_review', 'nonconformity')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('connector_check', 'github_scheduled_check')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NOT NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind = 'connector_check'
         AND proof_check_id IS NOT NULL AND proof_run_id IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NULL AND verified_at IS NOT NULL)
    );
