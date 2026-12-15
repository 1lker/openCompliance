-- ISO/IEC 27001:2022 clauses 9.2 (internal audits), 9.3 (management reviews) and 10.2
-- (nonconformities and corrective actions). Every record is workspace-scoped, dated, attributed,
-- append-only revisioned and selectable for an audit engagement. Workspace governance cadences
-- stay nullable until an operator sets them; corrective actions reuse remediation_tasks and its
-- existing 30/30/90/180-day severity defaults.

CREATE TABLE program_governance_cadences (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    internal_audit_interval_months integer CHECK (internal_audit_interval_months > 0),
    internal_audit_next_due_on date CHECK (internal_audit_next_due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    management_review_interval_months integer CHECK (management_review_interval_months > 0),
    management_review_next_due_on date CHECK (management_review_next_due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    effectiveness_check_days integer CHECK (effectiveness_check_days > 0),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

-- Internal audits (clause 9.2): programme entry, fieldwork record, independence checks and findings.
CREATE TABLE internal_audits (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE internal_audit_revisions (
    workspace_id text NOT NULL,
    audit_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 2000),
    criteria text NOT NULL CHECK (length(criteria) BETWEEN 1 AND 2000),
    framework_codes jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(framework_codes) = 'array'),
    planned_date date NOT NULL CHECK (planned_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    status text NOT NULL CHECK (status IN ('planned', 'in_progress', 'completed')),
    auditor_member_id text,
    auditor_name text NOT NULL CHECK (length(auditor_name) BETWEEN 1 AND 160),
    auditor_affiliation text CHECK (length(auditor_affiliation) BETWEEN 1 AND 160),
    independence_note text NOT NULL CHECK (length(independence_note) BETWEEN 1 AND 2000),
    independence_conflict_control_ids bigint[] NOT NULL DEFAULT '{}',
    independence_conflict_reason text CHECK (length(independence_conflict_reason) BETWEEN 1 AND 2000),
    independence_acknowledged_by_member_id text,
    independence_acknowledged_at timestamptz,
    testing_guardrails text CHECK (length(testing_guardrails) BETWEEN 1 AND 2000),
    audit_date date CHECK (audit_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    areas_covered text CHECK (length(areas_covered) BETWEEN 1 AND 2000),
    evidence_reviewed text CHECK (length(evidence_reviewed) BETWEEN 1 AND 2000),
    summary text CHECK (length(summary) BETWEEN 1 AND 2000),
    completed_by_member_id text,
    completed_at timestamptz,
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, audit_id, revision),
    UNIQUE (workspace_id, audit_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, audit_id) REFERENCES internal_audits (workspace_id, id),
    CHECK (
        (cardinality(independence_conflict_control_ids) = 0
         AND independence_conflict_reason IS NULL
         AND independence_acknowledged_by_member_id IS NULL
         AND independence_acknowledged_at IS NULL)
        OR
        (cardinality(independence_conflict_control_ids) > 0
         AND independence_conflict_reason IS NOT NULL
         AND independence_acknowledged_by_member_id IS NOT NULL
         AND independence_acknowledged_at IS NOT NULL)
    ),
    CHECK (
        (status <> 'completed' AND completed_by_member_id IS NULL AND completed_at IS NULL)
        OR
        (status = 'completed'
         AND audit_date IS NOT NULL
         AND areas_covered IS NOT NULL
         AND evidence_reviewed IS NOT NULL
         AND completed_by_member_id IS NOT NULL
         AND completed_at IS NOT NULL)
    )
);

CREATE INDEX internal_audit_revisions_latest
    ON internal_audit_revisions (workspace_id, audit_id, revision DESC);

CREATE TABLE internal_audit_revision_controls (
    workspace_id text NOT NULL,
    audit_id bigint NOT NULL,
    revision integer NOT NULL,
    control_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, audit_id, revision, control_id),
    FOREIGN KEY (workspace_id, audit_id, revision)
        REFERENCES internal_audit_revisions (workspace_id, audit_id, revision),
    FOREIGN KEY (workspace_id, control_id)
        REFERENCES program_controls (workspace_id, id)
);

CREATE TABLE internal_audit_revision_scope_entries (
    workspace_id text NOT NULL,
    audit_id bigint NOT NULL,
    revision integer NOT NULL,
    scope_entry_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, audit_id, revision, scope_entry_id),
    FOREIGN KEY (workspace_id, audit_id, revision)
        REFERENCES internal_audit_revisions (workspace_id, audit_id, revision),
    FOREIGN KEY (workspace_id, scope_entry_id)
        REFERENCES program_scope_entries (workspace_id, id)
);

CREATE TABLE internal_audit_findings (
    workspace_id text NOT NULL,
    audit_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    audit_revision integer NOT NULL CHECK (audit_revision > 0),
    grade text NOT NULL CHECK (grade IN (
        'major_nonconformity',
        'minor_nonconformity',
        'observation',
        'opportunity'
    )),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    control_id bigint,
    clause_ref text CHECK (length(clause_ref) BETWEEN 1 AND 64),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, audit_id, id),
    UNIQUE (workspace_id, audit_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, audit_id, audit_revision)
        REFERENCES internal_audit_revisions (workspace_id, audit_id, revision),
    FOREIGN KEY (workspace_id, control_id)
        REFERENCES program_controls (workspace_id, id)
);

CREATE INDEX internal_audit_findings_by_audit
    ON internal_audit_findings (workspace_id, audit_id, id);

-- Management reviews (clause 9.3): meeting record, attendees, 8-item 9.3.2 checklist, outputs and actions.
CREATE TABLE management_reviews (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE management_review_revisions (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    review_date date NOT NULL CHECK (review_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    status text NOT NULL CHECK (status IN ('draft', 'completed')),
    attendees jsonb NOT NULL CHECK (jsonb_typeof(attendees) = 'array'),
    inputs jsonb NOT NULL CHECK (jsonb_typeof(inputs) = 'array'),
    decisions jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(decisions) = 'array'),
    summary text CHECK (length(summary) BETWEEN 1 AND 2000),
    completed_by_member_id text,
    completed_at timestamptz,
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, review_id, revision),
    UNIQUE (workspace_id, review_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, review_id) REFERENCES management_reviews (workspace_id, id),
    CHECK (
        (status = 'draft' AND completed_by_member_id IS NULL AND completed_at IS NULL)
        OR
        (status = 'completed' AND completed_by_member_id IS NOT NULL AND completed_at IS NOT NULL)
    )
);

CREATE INDEX management_review_revisions_latest
    ON management_review_revisions (workspace_id, review_id, revision DESC);

CREATE TABLE management_review_actions (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    created_in_revision integer NOT NULL CHECK (created_in_revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text CHECK (length(description) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL,
    due_on date NOT NULL CHECK (due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'completed')),
    completed_by_member_id text,
    completed_at timestamptz,
    completed_in_revision integer CHECK (completed_in_revision > 0),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, review_id, id),
    UNIQUE (workspace_id, review_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, review_id) REFERENCES management_reviews (workspace_id, id),
    FOREIGN KEY (workspace_id, review_id, created_in_revision)
        REFERENCES management_review_revisions (workspace_id, review_id, revision),
    FOREIGN KEY (workspace_id, review_id, completed_in_revision)
        REFERENCES management_review_revisions (workspace_id, review_id, revision),
    CHECK (
        (status = 'open'
         AND completed_by_member_id IS NULL
         AND completed_at IS NULL
         AND completed_in_revision IS NULL)
        OR
        (status = 'completed'
         AND completed_by_member_id IS NOT NULL
         AND completed_at IS NOT NULL
         AND completed_in_revision IS NOT NULL
         AND completed_in_revision >= created_in_revision)
    )
);

CREATE INDEX management_review_actions_by_review
    ON management_review_actions (workspace_id, review_id, id);

CREATE TABLE management_review_revision_audits (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    revision integer NOT NULL,
    audit_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, review_id, revision, audit_id),
    FOREIGN KEY (workspace_id, review_id, revision)
        REFERENCES management_review_revisions (workspace_id, review_id, revision),
    FOREIGN KEY (workspace_id, audit_id)
        REFERENCES internal_audits (workspace_id, id)
);

-- Nonconformities and corrective actions (clause 10.2), backed by remediation_tasks.
CREATE TABLE nonconformities (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    remediation_task_id bigint,
    source_kind text NOT NULL CHECK (source_kind IN (
        'internal_audit',
        'external_audit',
        'incident',
        'failed_check',
        'review'
    )),
    internal_audit_id bigint,
    internal_audit_finding_id bigint,
    audit_engagement_id text,
    audit_feedback_id bigint,
    check_id text,
    management_review_id bigint,
    discovered_on date NOT NULL CHECK (discovered_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, remediation_task_id)
        REFERENCES remediation_tasks (workspace_id, id),
    FOREIGN KEY (workspace_id, internal_audit_id)
        REFERENCES internal_audits (workspace_id, id),
    FOREIGN KEY (workspace_id, internal_audit_id, internal_audit_finding_id)
        REFERENCES internal_audit_findings (workspace_id, audit_id, id),
    FOREIGN KEY (workspace_id, audit_engagement_id, audit_feedback_id)
        REFERENCES audit_engagement_feedback (workspace_id, engagement_id, id),
    FOREIGN KEY (workspace_id, check_id)
        REFERENCES checks (workspace_id, id),
    FOREIGN KEY (workspace_id, management_review_id)
        REFERENCES management_reviews (workspace_id, id),
    CHECK (internal_audit_finding_id IS NULL OR internal_audit_id IS NOT NULL),
    CHECK (internal_audit_id IS NULL OR source_kind = 'internal_audit'),
    CHECK ((audit_engagement_id IS NULL) = (audit_feedback_id IS NULL)),
    CHECK (audit_engagement_id IS NULL OR source_kind = 'external_audit'),
    CHECK (check_id IS NULL OR source_kind = 'failed_check'),
    CHECK (management_review_id IS NULL OR source_kind = 'review')
);

CREATE UNIQUE INDEX nonconformities_one_per_engagement_feedback
    ON nonconformities (workspace_id, audit_engagement_id, audit_feedback_id)
    WHERE audit_feedback_id IS NOT NULL;

CREATE INDEX nonconformities_by_remediation_task
    ON nonconformities (workspace_id, remediation_task_id)
    WHERE remediation_task_id IS NOT NULL;

CREATE TABLE nonconformity_revisions (
    workspace_id text NOT NULL,
    nonconformity_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    correction text CHECK (length(correction) BETWEEN 1 AND 2000),
    root_cause text CHECK (length(root_cause) BETWEEN 1 AND 2000),
    corrective_action text CHECK (length(corrective_action) BETWEEN 1 AND 2000),
    severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    owner_member_id text NOT NULL,
    due_on date NOT NULL CHECK (due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    due_reason text CHECK (length(due_reason) BETWEEN 1 AND 2000),
    status text NOT NULL CHECK (status IN ('open', 'action_completed', 'closed')),
    control_id bigint,
    revised_by_member_id text NOT NULL,
    revised_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, nonconformity_id, revision),
    UNIQUE (workspace_id, nonconformity_id, revised_by_member_id, request_id),
    FOREIGN KEY (workspace_id, nonconformity_id)
        REFERENCES nonconformities (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id)
        REFERENCES program_controls (workspace_id, id)
);

CREATE INDEX nonconformity_revisions_latest
    ON nonconformity_revisions (workspace_id, nonconformity_id, revision DESC);

CREATE TABLE nonconformity_effectiveness_reviews (
    workspace_id text NOT NULL,
    nonconformity_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    nonconformity_revision integer NOT NULL CHECK (nonconformity_revision > 0),
    reviewed_owner_member_id text NOT NULL,
    reviewer_member_id text NOT NULL,
    reviewed_on date NOT NULL CHECK (reviewed_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    outcome text NOT NULL CHECK (outcome IN ('effective', 'not_effective')),
    notes text NOT NULL CHECK (length(notes) BETWEEN 1 AND 2000),
    evidence_document_id bigint,
    evidence_document_version integer,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, nonconformity_id, id),
    UNIQUE (workspace_id, nonconformity_id, reviewer_member_id, request_id),
    FOREIGN KEY (workspace_id, nonconformity_id, nonconformity_revision)
        REFERENCES nonconformity_revisions (workspace_id, nonconformity_id, revision),
    FOREIGN KEY (workspace_id, evidence_document_id, evidence_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    CHECK (reviewer_member_id <> reviewed_owner_member_id),
    CHECK ((evidence_document_id IS NULL) = (evidence_document_version IS NULL))
);

CREATE INDEX nonconformity_effectiveness_reviews_by_nonconformity
    ON nonconformity_effectiveness_reviews (workspace_id, nonconformity_id, id);

CREATE TABLE management_review_revision_nonconformities (
    workspace_id text NOT NULL,
    review_id bigint NOT NULL,
    revision integer NOT NULL,
    nonconformity_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, review_id, revision, nonconformity_id),
    FOREIGN KEY (workspace_id, review_id, revision)
        REFERENCES management_review_revisions (workspace_id, review_id, revision),
    FOREIGN KEY (workspace_id, nonconformity_id)
        REFERENCES nonconformities (workspace_id, id)
);

-- Engagement selection pinning tables (snapshot at selection time, mirroring audit_engagement_risks).
CREATE TABLE audit_engagement_internal_audits (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    audit_id bigint NOT NULL,
    audit_revision integer NOT NULL CHECK (audit_revision > 0),
    PRIMARY KEY (workspace_id, engagement_id, audit_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, audit_id, audit_revision)
        REFERENCES internal_audit_revisions (workspace_id, audit_id, revision)
);

CREATE TABLE audit_engagement_management_reviews (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    review_id bigint NOT NULL,
    review_revision integer NOT NULL CHECK (review_revision > 0),
    PRIMARY KEY (workspace_id, engagement_id, review_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, review_id, review_revision)
        REFERENCES management_review_revisions (workspace_id, review_id, revision)
);

CREATE TABLE audit_engagement_nonconformities (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    nonconformity_id bigint NOT NULL,
    nonconformity_revision integer NOT NULL CHECK (nonconformity_revision > 0),
    PRIMARY KEY (workspace_id, engagement_id, nonconformity_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, nonconformity_id, nonconformity_revision)
        REFERENCES nonconformity_revisions (workspace_id, nonconformity_id, revision)
);

-- Restate remediation_tasks source and closure checks (from 0106 and 0137) to include nonconformities.
ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_source,
    ADD CONSTRAINT remediation_tasks_source CHECK (
        (source_kind = 'github_scheduled_check'
         AND failure_run_id IS NOT NULL AND failure_check_id IS NOT NULL AND source_id = failure_check_id)
        OR
        (source_kind = 'connector_check'
         AND failure_run_id IS NULL AND failure_check_id IS NOT NULL AND due_on IS NOT NULL)
        OR
        (source_kind IN (
            'review_disposition',
            'external_finding',
            'vendor_finding',
            'control_review',
            'nonconformity'
         )
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
    ),
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        (source_kind IN ('vendor_finding', 'control_review', 'nonconformity')
         AND closure_note IS NOT NULL AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    );

CREATE UNIQUE INDEX remediation_tasks_one_per_nonconformity
    ON remediation_tasks (workspace_id, source_id)
    WHERE source_kind = 'nonconformity';

-- Restate access_events_kind_check (from 0154) with the full union of kinds on main plus governance events.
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
    'trust_center_document_published', 'trust_center_document_withdrawn',
    'trust_center_settings_updated',
    'dsr_created', 'dsr_updated', 'dsr_identity_updated', 'dsr_clock_paused',
    'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed', 'dsr_anonymised',
    'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'incident_created', 'incident_updated', 'incident_state_changed',
    'incident_timeline_recorded', 'incident_breach_updated', 'incident_closed',
    'incident_engagement_pinned', 'incident_engagement_unpinned', 'audit_incident_read',
    'change_record_created', 'change_record_submitted', 'change_record_approved',
    'change_record_rejected', 'change_record_implemented', 'change_record_closed',
    'change_record_imported', 'change_record_settings_updated', 'api_token_change_recorded',
    'processing_activity_created', 'processing_activity_revised', 'processing_activity_reviewed',
    'processing_dpia_screened', 'processing_dpia_recorded', 'processing_register_exported',
    'audit_processing_export_selected', 'audit_processing_export_removed',
    'audit_processing_export_read',
    'internal_audit_created', 'internal_audit_revised', 'internal_audit_finding_recorded',
    'audit_internal_audit_read', 'management_review_created', 'management_review_revised',
    'management_review_completed', 'audit_management_review_read', 'nonconformity_created',
    'nonconformity_revised', 'nonconformity_effectiveness_reviewed', 'audit_nonconformity_read',
    'governance_cadence_updated'
));

ALTER TABLE access_events ADD CONSTRAINT access_events_audit_governance_target_check CHECK (
    kind NOT IN (
        'audit_internal_audit_read',
        'audit_management_review_read',
        'audit_nonconformity_read'
    )
    OR (
        audit_engagement_id IS NOT NULL
        AND audit_item_id IS NOT NULL
        AND audit_item_id ~ '^[1-9][0-9]*$'
        AND check_id IS NULL
        AND external_finding_id IS NULL
        AND control_id IS NULL
        AND control_revision IS NULL
        AND applicability_statement_id IS NULL
        AND policy_id IS NULL
        AND policy_revision IS NULL
        AND document_id IS NULL
        AND document_version IS NULL
    )
);
