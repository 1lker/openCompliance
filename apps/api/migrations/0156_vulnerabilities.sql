-- Vulnerability register (IAN-121):
-- - workspace deadline policy (fix-by days per severity, default severity scale, complete-scan auto-close rule)
-- - vulnerability records with immutable due_date computed once at recording and permanent closed_timeliness
-- - dual-control acceptance proposals/decisions (approver <> proposer) with expiry returning to open
-- - two-person false-positive proposals/decisions (confirmer <> proposer) with required reason
-- - append-only vulnerability history and CSV import batch audit trail
-- - per-engagement reviewer visibility selections (reviewers read only selected findings in open engagements)

CREATE TABLE vulnerability_policies (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    critical_days integer NOT NULL CHECK (critical_days >= 1),
    high_days integer NOT NULL CHECK (high_days >= 1),
    medium_days integer NOT NULL CHECK (medium_days >= 1),
    low_days integer NOT NULL CHECK (low_days >= 1),
    default_severity_scale text NOT NULL CHECK (default_severity_scale IN ('cvss_v3', 'cvss_v4', 'qualitative')),
    close_missing_on_complete_scan boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL
);

CREATE TABLE vulnerability_policy_updates (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    critical_days integer NOT NULL CHECK (critical_days >= 1),
    high_days integer NOT NULL CHECK (high_days >= 1),
    medium_days integer NOT NULL CHECK (medium_days >= 1),
    low_days integer NOT NULL CHECK (low_days >= 1),
    default_severity_scale text NOT NULL CHECK (default_severity_scale IN ('cvss_v3', 'cvss_v4', 'qualitative')),
    close_missing_on_complete_scan boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, updated_by_member_id, request_id)
);

CREATE TABLE vulnerability_import_batches (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source text NOT NULL CHECK (source IN ('scanner_import', 'penetration_test')),
    scanner_name text NOT NULL CHECK (length(scanner_name) BETWEEN 1 AND 120),
    scan_complete boolean NOT NULL DEFAULT false,
    close_missing_applied boolean NOT NULL DEFAULT false,
    csv_digest text NOT NULL CHECK (csv_digest ~ '^[0-9a-f]{64}$'),
    created_count integer NOT NULL CHECK (created_count >= 0),
    updated_count integer NOT NULL CHECK (updated_count >= 0),
    unchanged_count integer NOT NULL CHECK (unchanged_count >= 0),
    closed_as_fixed_count integer NOT NULL CHECK (closed_as_fixed_count >= 0),
    imported_by_member_id text NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, imported_by_member_id, request_id)
);

CREATE TABLE vulnerabilities (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    source text NOT NULL CHECK (source IN ('scanner_import', 'penetration_test', 'manual')),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    affected_scope_id bigint,
    severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    severity_scale text NOT NULL CHECK (severity_scale IN ('cvss_v3', 'cvss_v4', 'qualitative')),
    -- Stored in integer tenths (0..=100 representing 0.0..=10.0) for exact comparison without float drift.
    cvss_score_tenths smallint CHECK (cvss_score_tenths IS NULL OR cvss_score_tenths BETWEEN 0 AND 100),
    cvss_vector text CHECK (cvss_vector IS NULL OR length(cvss_vector) BETWEEN 1 AND 2000),
    found_at date NOT NULL CHECK (found_at BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    -- Computed once at recording from found_at + workspace policy days; never recomputed when policy changes.
    due_date date NOT NULL CHECK (due_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31' AND due_date >= found_at),
    policy_days_at_recording integer NOT NULL CHECK (policy_days_at_recording >= 1),
    owner_member_id text NOT NULL,
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'fixed', 'accepted', 'false_positive')),
    closed_timeliness text CHECK (closed_timeliness IS NULL OR closed_timeliness IN ('on_time', 'late')),
    ever_closed_late boolean NOT NULL DEFAULT false,
    closed_at timestamptz,
    closed_by_member_id text,
    closure_evidence_note text CHECK (closure_evidence_note IS NULL OR length(closure_evidence_note) BETWEEN 1 AND 2000),
    closure_evidence_reference text CHECK (closure_evidence_reference IS NULL OR length(closure_evidence_reference) BETWEEN 1 AND 160),
    closure_evidence_document_id bigint,
    closure_scan_batch_id bigint,
    accepted_expires_on date CHECK (accepted_expires_on IS NULL OR accepted_expires_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    references_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(references_json) = 'array'),
    scanner_name text CHECK (scanner_name IS NULL OR length(scanner_name) BETWEEN 1 AND 120),
    external_key text CHECK (external_key IS NULL OR length(external_key) BETWEEN 1 AND 160),
    import_batch_id bigint,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    request_id text,
    request_digest bytea CHECK (request_digest IS NULL OR octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, affected_scope_id) REFERENCES program_scope_entries (workspace_id, id),
    FOREIGN KEY (workspace_id, closure_evidence_document_id) REFERENCES evidence_documents (workspace_id, id),
    FOREIGN KEY (workspace_id, import_batch_id) REFERENCES vulnerability_import_batches (workspace_id, id),
    FOREIGN KEY (workspace_id, closure_scan_batch_id) REFERENCES vulnerability_import_batches (workspace_id, id),
    CHECK ((status = 'fixed') = (closed_timeliness IS NOT NULL)),
    CHECK (
        status <> 'fixed' OR (
            closed_at IS NOT NULL
            AND closed_by_member_id IS NOT NULL
            AND (
                closure_evidence_note IS NOT NULL
                OR closure_evidence_reference IS NOT NULL
                OR closure_evidence_document_id IS NOT NULL
                OR closure_scan_batch_id IS NOT NULL
            )
        )
    ),
    CHECK ((status = 'accepted') = (accepted_expires_on IS NOT NULL)),
    CHECK (status <> 'false_positive' OR (closed_at IS NOT NULL AND closed_by_member_id IS NOT NULL)),
    CHECK (NOT ever_closed_late OR closed_timeliness IS NULL OR closed_timeliness = 'late'),
    CHECK ((request_id IS NULL) = (request_digest IS NULL))
);

CREATE INDEX vulnerabilities_workspace_recent
    ON vulnerabilities (workspace_id, id DESC);

CREATE UNIQUE INDEX vulnerabilities_create_request
    ON vulnerabilities (workspace_id, created_by_member_id, request_id)
    WHERE request_id IS NOT NULL;

CREATE UNIQUE INDEX vulnerabilities_scanner_external_key
    ON vulnerabilities (workspace_id, lower(scanner_name), lower(external_key))
    WHERE scanner_name IS NOT NULL AND external_key IS NOT NULL;

CREATE TABLE vulnerability_acceptances (
    workspace_id text NOT NULL,
    vulnerability_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    expires_on date NOT NULL CHECK (expires_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    proposed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    proposed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    decision text CHECK (decision IS NULL OR decision IN ('approved', 'rejected')),
    decision_reason text CHECK (decision_reason IS NULL OR length(decision_reason) BETWEEN 1 AND 2000),
    decided_at timestamptz,
    decided_by_member_id text,
    decision_request_id text,
    PRIMARY KEY (workspace_id, vulnerability_id, id),
    UNIQUE (workspace_id, proposed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, vulnerability_id) REFERENCES vulnerabilities (workspace_id, id),
    CHECK (
        (decision IS NULL AND decision_reason IS NULL AND decided_at IS NULL AND decided_by_member_id IS NULL AND decision_request_id IS NULL)
        OR (decision IS NOT NULL AND decision_reason IS NOT NULL AND decided_at IS NOT NULL AND decided_by_member_id IS NOT NULL AND decision_request_id IS NOT NULL)
    ),
    CHECK (decided_by_member_id IS NULL OR decided_by_member_id <> proposed_by_member_id)
);

CREATE UNIQUE INDEX vulnerability_acceptances_decision_request
    ON vulnerability_acceptances (workspace_id, decided_by_member_id, decision_request_id)
    WHERE decision_request_id IS NOT NULL;

CREATE TABLE vulnerability_false_positive_proposals (
    workspace_id text NOT NULL,
    vulnerability_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    proposed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    proposed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    decision text CHECK (decision IS NULL OR decision IN ('confirmed', 'rejected')),
    decision_reason text CHECK (decision_reason IS NULL OR length(decision_reason) BETWEEN 1 AND 2000),
    decided_at timestamptz,
    decided_by_member_id text,
    decision_request_id text,
    PRIMARY KEY (workspace_id, vulnerability_id, id),
    UNIQUE (workspace_id, proposed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, vulnerability_id) REFERENCES vulnerabilities (workspace_id, id),
    CHECK (
        (decision IS NULL AND decision_reason IS NULL AND decided_at IS NULL AND decided_by_member_id IS NULL AND decision_request_id IS NULL)
        OR (decision IS NOT NULL AND decision_reason IS NOT NULL AND decided_at IS NOT NULL AND decided_by_member_id IS NOT NULL AND decision_request_id IS NOT NULL)
    ),
    CHECK (decided_by_member_id IS NULL OR decided_by_member_id <> proposed_by_member_id)
);

CREATE UNIQUE INDEX vulnerability_fp_decision_request
    ON vulnerability_false_positive_proposals (workspace_id, decided_by_member_id, decision_request_id)
    WHERE decision_request_id IS NOT NULL;

CREATE TABLE vulnerability_history (
    workspace_id text NOT NULL,
    vulnerability_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (kind IN (
        'created', 'updated', 'fixed', 'reopened',
        'acceptance_proposed', 'acceptance_approved', 'acceptance_rejected', 'acceptance_expired',
        'false_positive_proposed', 'false_positive_confirmed', 'false_positive_rejected',
        'imported_created', 'imported_updated', 'imported_closed_fixed',
        'reviewer_selected', 'reviewer_unselected'
    )),
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 2000),
    actor_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text,
    request_digest bytea CHECK (request_digest IS NULL OR octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, vulnerability_id, id),
    FOREIGN KEY (workspace_id, vulnerability_id) REFERENCES vulnerabilities (workspace_id, id),
    CHECK ((request_id IS NULL) = (request_digest IS NULL))
);

CREATE UNIQUE INDEX vulnerability_history_action_request
    ON vulnerability_history (workspace_id, actor_member_id, request_id)
    WHERE request_id IS NOT NULL;

CREATE TABLE vulnerability_reviewer_selections (
    workspace_id text NOT NULL,
    vulnerability_id bigint NOT NULL,
    engagement_id text NOT NULL,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id, vulnerability_id),
    FOREIGN KEY (workspace_id, vulnerability_id) REFERENCES vulnerabilities (workspace_id, id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id)
);

CREATE INDEX vulnerability_reviewer_selections_by_vuln
    ON vulnerability_reviewer_selections (workspace_id, vulnerability_id);

ALTER TABLE access_events
    ADD COLUMN vulnerability_id bigint,
    ADD FOREIGN KEY (workspace_id, vulnerability_id)
        REFERENCES vulnerabilities (workspace_id, id);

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
    'nonconformity_revised'));

ALTER TABLE access_events ADD CONSTRAINT access_events_vulnerability_target_check CHECK (
    (kind IN (
        'vulnerability_created', 'vulnerability_updated', 'vulnerability_fixed',
        'vulnerability_reopened', 'vulnerability_acceptance_proposed',
        'vulnerability_acceptance_approved', 'vulnerability_acceptance_rejected',
        'vulnerability_false_positive_proposed', 'vulnerability_false_positive_confirmed',
        'vulnerability_false_positive_rejected', 'vulnerability_reviewer_selected',
        'vulnerability_reviewer_unselected'
    )) = (vulnerability_id IS NOT NULL)
);
