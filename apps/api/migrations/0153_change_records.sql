-- Non-code change management register (IAN-122): change records outside a code host,
-- independent approval enforcement, emergency post-implementation approval window settings,
-- linked evidence documents (IAN-60), append-only lifecycle history, idempotent CSV imports,
-- automation API submissions (IAN-119), and audit-engagement sampling links (for IAN-112).

CREATE TYPE change_record_type AS ENUM ('standard', 'normal', 'emergency');

CREATE TYPE change_record_category AS ENUM (
    'cloud-console-and-iam',
    'idp-and-sso-policies',
    'saas-security-configuration',
    'dns-tls-and-email-auth',
    'production-database-manual',
    'endpoint-mdm-and-edr-policies'
);

CREATE TYPE change_record_state AS ENUM (
    'draft',
    'awaiting_approval',
    'approved',
    'implemented',
    'implemented_without_approval',
    'closed',
    'rejected'
);

CREATE TYPE change_implementation_outcome AS ENUM ('successful', 'rolled_back', 'failed');

CREATE TYPE change_record_source AS ENUM ('manual', 'csv_import', 'automation_api');

-- Workspace-level emergency post-implementation approval window (no default; operator-configured
-- positive whole number of hours with no upper bound).
CREATE TABLE change_record_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    emergency_approval_window_hours integer NOT NULL
        CHECK (emergency_approval_window_hours >= 1),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- Recorded CSV import batches for auditability and request-ID replay.
CREATE TABLE change_import_batches (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source_name text NOT NULL
        CHECK (length(source_name) BETWEEN 1 AND 160 AND btrim(source_name) = source_name),
    csv_digest text NOT NULL CHECK (csv_digest ~ '^[0-9a-f]{64}$'),
    total_rows integer NOT NULL CHECK (total_rows > 0),
    created_count integer NOT NULL CHECK (created_count >= 0),
    duplicate_count integer NOT NULL CHECK (duplicate_count >= 0),
    created_change_ids bigint[] NOT NULL DEFAULT '{}',
    imported_by_member_id text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL CHECK (request_id ~ '^[a-z0-9_-]{1,64}$'),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, imported_by_member_id, request_id),
    CHECK (created_count + duplicate_count = total_rows)
);

CREATE INDEX change_import_batches_recent
    ON change_import_batches (workspace_id, id DESC);

CREATE TABLE change_records (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160 AND btrim(title) = title),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    system_scope_entry_id bigint,
    category change_record_category NOT NULL,
    change_type change_record_type NOT NULL,
    state change_record_state NOT NULL,
    -- Preserves the unapproved-implementation flag even after the record is closed.
    implemented_without_approval boolean NOT NULL DEFAULT false,
    requester_member_id text NOT NULL,
    planned_at timestamptz CHECK (
        planned_at IS NULL OR (
            planned_at >= TIMESTAMPTZ '0001-01-01 00:00:00+00'
            AND planned_at < TIMESTAMPTZ '10000-01-01 00:00:00+00'
        )
    ),
    actual_at timestamptz CHECK (
        actual_at IS NULL OR (
            actual_at >= TIMESTAMPTZ '0001-01-01 00:00:00+00'
            AND actual_at < TIMESTAMPTZ '10000-01-01 00:00:00+00'
        )
    ),
    risk_impact_note text NOT NULL DEFAULT '' CHECK (length(risk_impact_note) <= 2000),
    testing_note text NOT NULL DEFAULT '' CHECK (length(testing_note) <= 2000),
    rollback_plan text NOT NULL DEFAULT '' CHECK (length(rollback_plan) <= 2000),
    linked_ticket_ref text CHECK (
        linked_ticket_ref IS NULL OR (
            length(linked_ticket_ref) BETWEEN 1 AND 160
            AND btrim(linked_ticket_ref) = linked_ticket_ref
        )
    ),
    -- Six-step non-code change approval and rollback checklist.
    checklist_steps boolean[] NOT NULL DEFAULT ARRAY[false, false, false, false, false, false]
        CHECK (cardinality(checklist_steps) = 6),
    source change_record_source NOT NULL DEFAULT 'manual',
    source_name text CHECK (
        source_name IS NULL OR (
            length(source_name) BETWEEN 1 AND 160
            AND btrim(source_name) = source_name
        )
    ),
    imported_at timestamptz,
    import_batch_id bigint,
    api_token_id bigint,
    external_ref text CHECK (
        external_ref IS NULL OR (
            length(external_ref) BETWEEN 1 AND 160
            AND btrim(external_ref) = external_ref
        )
    ),
    import_dedup_key text CHECK (import_dedup_key IS NULL OR import_dedup_key ~ '^[0-9a-f]{64}$'),
    request_id text CHECK (request_id IS NULL OR request_id ~ '^[a-z0-9_-]{1,64}$'),
    request_digest bytea CHECK (request_digest IS NULL OR octet_length(request_digest) = 32),
    submitted_at timestamptz,
    submitted_by_member_id text,
    approved_at timestamptz,
    approved_by_member_id text,
    approval_note text CHECK (approval_note IS NULL OR length(approval_note) <= 2000),
    rejected_at timestamptz,
    rejected_by_member_id text,
    rejection_reason text CHECK (rejection_reason IS NULL OR length(rejection_reason) BETWEEN 1 AND 2000),
    implemented_at timestamptz,
    implemented_by_member_id text,
    outcome change_implementation_outcome,
    implementation_notes text CHECK (implementation_notes IS NULL OR length(implementation_notes) <= 2000),
    closed_at timestamptz,
    closed_by_member_id text,
    closure_note text CHECK (closure_note IS NULL OR length(closure_note) <= 2000),
    emergency_approval_window_hours integer
        CHECK (emergency_approval_window_hours IS NULL OR emergency_approval_window_hours >= 1),
    emergency_approval_due_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, system_scope_entry_id)
        REFERENCES program_scope_entries (workspace_id, id),
    FOREIGN KEY (workspace_id, import_batch_id)
        REFERENCES change_import_batches (workspace_id, id),
    FOREIGN KEY (workspace_id, api_token_id)
        REFERENCES api_tokens (workspace_id, id),
    -- Separation of duties: the requester can never approve their own change.
    CHECK (approved_by_member_id IS NULL OR approved_by_member_id <> requester_member_id),
    CHECK (approved_by_member_id IS NULL OR approved_at IS NOT NULL),
    CHECK ((submitted_at IS NULL) = (submitted_by_member_id IS NULL)),
    CHECK ((rejected_at IS NULL) = (rejected_by_member_id IS NULL)),
    CHECK ((rejected_at IS NULL) = (rejection_reason IS NULL)),
    CHECK ((implemented_at IS NULL) = (implemented_by_member_id IS NULL)),
    CHECK ((closed_at IS NULL) = (closed_by_member_id IS NULL)),
    CHECK ((emergency_approval_window_hours IS NULL) = (emergency_approval_due_at IS NULL)),
    CHECK (emergency_approval_due_at IS NULL OR change_type = 'emergency'),
    CHECK (state <> 'implemented_without_approval' OR implemented_without_approval),
    CHECK ((source = 'csv_import') = (import_batch_id IS NOT NULL)),
    CHECK ((source = 'automation_api') = (api_token_id IS NOT NULL))
);

CREATE UNIQUE INDEX change_records_create_request_id
    ON change_records (workspace_id, requester_member_id, request_id)
    WHERE request_id IS NOT NULL;

CREATE UNIQUE INDEX change_records_import_dedup
    ON change_records (workspace_id, import_dedup_key)
    WHERE import_dedup_key IS NOT NULL;

CREATE INDEX change_records_workspace_recent
    ON change_records (workspace_id, id DESC);

CREATE INDEX change_records_workspace_state
    ON change_records (workspace_id, state, id DESC);

CREATE INDEX change_records_workspace_period
    ON change_records (workspace_id, COALESCE(actual_at, planned_at, created_at) DESC, id DESC);

-- Evidence documents linked to a change record's implementation (IAN-60).
CREATE TABLE change_record_evidence_documents (
    workspace_id text NOT NULL,
    change_id bigint NOT NULL,
    document_id bigint NOT NULL,
    document_version integer NOT NULL CHECK (document_version > 0),
    linked_by_member_id text NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, change_id, document_id),
    FOREIGN KEY (workspace_id, change_id)
        REFERENCES change_records (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version)
);

CREATE INDEX change_record_evidence_documents_by_change
    ON change_record_evidence_documents (workspace_id, change_id, document_id);

-- Append-only lifecycle history per change record, also recording transition request IDs for replay.
CREATE TABLE change_record_history (
    workspace_id text NOT NULL,
    change_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    action text NOT NULL CHECK (action IN (
        'created',
        'edited',
        'submitted',
        'approved',
        'rejected',
        'implemented',
        'implemented_without_approval',
        'closed',
        'imported',
        'api_recorded'
    )),
    actor_member_id text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    from_state change_record_state,
    to_state change_record_state NOT NULL,
    note text CHECK (note IS NULL OR length(note) <= 2000),
    request_id text CHECK (request_id IS NULL OR request_id ~ '^[a-z0-9_-]{1,64}$'),
    request_digest bytea CHECK (request_digest IS NULL OR octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, change_id)
        REFERENCES change_records (workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX change_record_history_by_change
    ON change_record_history (workspace_id, change_id, id DESC);

CREATE UNIQUE INDEX change_record_history_action_replay
    ON change_record_history (workspace_id, change_id, actor_member_id, request_id)
    WHERE request_id IS NOT NULL;

-- Automation API idempotency records (IAN-119).
CREATE TABLE change_record_api_submissions (
    workspace_id text NOT NULL,
    api_token_id bigint NOT NULL,
    idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[a-z0-9_-]{1,64}$'),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    change_id bigint NOT NULL,
    received_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, api_token_id, idempotency_key),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id),
    FOREIGN KEY (workspace_id, change_id)
        REFERENCES change_records (workspace_id, id) ON DELETE CASCADE
);

-- Change records sampled for an audit engagement (populated by IAN-112). A reviewer reads only
-- change records sampled in an open audit engagement they belong to.
CREATE TABLE audit_engagement_changes (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    change_id bigint NOT NULL,
    sampled_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id, change_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, change_id) REFERENCES change_records (workspace_id, id)
);

-- Restate access_events_kind_check with the exact union of every kind on main plus change record kinds.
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
    'incident_created', 'incident_updated', 'incident_state_changed',
    'incident_timeline_recorded', 'incident_breach_updated', 'incident_closed',
    'incident_engagement_pinned', 'incident_engagement_unpinned', 'audit_incident_read',
    'change_record_created', 'change_record_submitted', 'change_record_approved',
    'change_record_rejected', 'change_record_implemented', 'change_record_closed',
    'change_record_imported', 'change_record_settings_updated', 'api_token_change_recorded'));

-- Restate access_events_api_token_target_check preserving all existing kinds from 0143 plus
-- api_token_change_recorded.
ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check CHECK (
    CASE
        WHEN kind IN ('api_token_created', 'api_token_revoked', 'api_token_refused',
                      'api_token_status_read', 'api_token_result_pushed',
                      'api_token_change_recorded')
            THEN api_token_id IS NOT NULL
        WHEN kind IN ('document_uploaded', 'control_evidence_attached',
                      'control_evidence_submitted')
            THEN true
        ELSE api_token_id IS NULL
    END
);
