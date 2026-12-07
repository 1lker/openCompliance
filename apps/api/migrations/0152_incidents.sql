-- Security incidents and personal data breaches register (IAN-98):
-- - incident records with kind (security, personal_data_breach, both), exercise flag,
--   editable severity tiers, lifecycle states, NIST CSF 2.0 function, affected systems
--   (Program scope entries), linked controls/risks/documents, and closing review
-- - append-only immutable timeline enforced by trigger
-- - personal data breach assessment with GDPR Art. 33 / Art. 34 decisions, 72-hour clock,
--   delay reason enforcement when notified late, and Art. 33(5) internal breach record fields
-- - owned follow-up items created on closing review
-- - audit engagement selection with restricted breach fields redacted by default

CREATE TYPE incident_kind AS ENUM ('security', 'personal_data_breach', 'both');
CREATE TYPE incident_severity AS ENUM ('critical', 'high', 'medium', 'low');
CREATE TYPE incident_state AS ENUM ('open', 'investigating', 'contained', 'resolved', 'closed');
CREATE TYPE incident_csf_function AS ENUM ('govern', 'identify', 'protect', 'detect', 'respond', 'recover');
CREATE TYPE incident_timeline_kind AS ENUM (
    'detection',
    'triage',
    'containment',
    'investigation',
    'breach_assessment',
    'notification',
    'eradication',
    'recovery',
    'communication',
    'correction',
    'state_change',
    'closure',
    'note'
);
CREATE TYPE breach_processing_role AS ENUM ('controller', 'processor', 'both');
CREATE TYPE breach_risk_level AS ENUM ('unlikely', 'likely', 'high_risk');
CREATE TYPE breach_notification_decision AS ENUM ('pending', 'notify', 'not_required');
CREATE TYPE breach_art34_exemption AS ENUM (
    'encryption_unintelligible',
    'risk_mitigated',
    'disproportionate_effort_public_notice'
);
CREATE TYPE incident_follow_up_status AS ENUM ('open', 'completed');

CREATE TABLE incident_workspace_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    -- Hours before the 72-hour statutory GDPR Art. 33(1) deadline that count as due soon.
    -- NULL disables the due-soon warning window.
    breach_due_soon_hours integer CHECK (breach_due_soon_hours IS NULL OR breach_due_soon_hours BETWEEN 1 AND 71),
    -- Editable severity tier labels, criteria and optional operator-defined response SLAs.
    severity_tiers jsonb NOT NULL CHECK (jsonb_typeof(severity_tiers) = 'array'),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp()
);

CREATE TABLE incidents (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    reference text NOT NULL CHECK (length(reference) BETWEEN 1 AND 32),
    kind incident_kind NOT NULL,
    is_exercise boolean NOT NULL DEFAULT false,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    severity incident_severity NOT NULL,
    state incident_state NOT NULL DEFAULT 'open',
    csf_function incident_csf_function,
    detected_at timestamptz NOT NULL,
    reported_at timestamptz NOT NULL,
    contained_at timestamptz,
    resolved_at timestamptz,
    closed_at timestamptz,
    reporter_member_id text NOT NULL,
    owner_member_id text NOT NULL,
    root_cause text CHECK (root_cause IS NULL OR length(root_cause) BETWEEN 1 AND 2000),
    corrective_actions text CHECK (corrective_actions IS NULL OR length(corrective_actions) BETWEEN 1 AND 2000),
    lessons_learned text CHECK (lessons_learned IS NULL OR length(lessons_learned) BETWEEN 1 AND 2000),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, reference),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK ((state = 'closed') = (closed_at IS NOT NULL))
);

CREATE INDEX incidents_workspace_list
    ON incidents (workspace_id, is_exercise, id DESC);

CREATE INDEX incidents_workspace_filters
    ON incidents (workspace_id, state, severity, kind, is_exercise);

-- Idempotency receipts for incident updates, state transitions, breach updates, closures,
-- follow-up completions, engagement pins and settings changes.
CREATE TABLE incident_mutation_requests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    actor_member_id text NOT NULL,
    request_id text NOT NULL,
    operation text NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
    target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 128),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, actor_member_id, request_id)
);

CREATE TABLE incident_scope_entries (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    scope_entry_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, incident_id, scope_entry_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    FOREIGN KEY (workspace_id, scope_entry_id) REFERENCES program_scope_entries (workspace_id, id)
);

CREATE TABLE incident_controls (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    control_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, incident_id, control_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id)
);

CREATE TABLE incident_risks (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    risk_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, incident_id, risk_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id)
);

CREATE TABLE incident_documents (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    document_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, incident_id, document_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id)
);

CREATE TABLE incident_timeline_entries (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at timestamptz NOT NULL,
    entry_kind incident_timeline_kind NOT NULL,
    csf_function incident_csf_function,
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 160),
    body text NOT NULL CHECK (length(body) BETWEEN 1 AND 2000),
    correction_of_entry_id bigint,
    author_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, incident_id, id),
    UNIQUE (workspace_id, incident_id, author_member_id, request_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    FOREIGN KEY (workspace_id, incident_id, correction_of_entry_id)
        REFERENCES incident_timeline_entries (workspace_id, incident_id, id),
    CHECK (correction_of_entry_id IS NULL OR correction_of_entry_id <> id)
);

CREATE INDEX incident_timeline_entries_recent
    ON incident_timeline_entries (workspace_id, incident_id, id DESC);

CREATE FUNCTION incident_timeline_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'incident timeline entries are append-only and cannot be modified or deleted'
        USING ERRCODE = 'restrict_violation';
END
$$;

CREATE TRIGGER incident_timeline_no_update_or_delete
    BEFORE UPDATE OR DELETE ON incident_timeline_entries
    FOR EACH ROW EXECUTE FUNCTION incident_timeline_immutable();

CREATE TABLE incident_breach_assessments (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    processing_role breach_processing_role NOT NULL DEFAULT 'controller',
    aware_at timestamptz,
    breach_types text[] NOT NULL DEFAULT ARRAY[]::text[]
        CHECK (breach_types <@ ARRAY['confidentiality', 'integrity', 'availability']::text[]),
    risk_to_individuals breach_risk_level,
    data_subject_categories text[] NOT NULL DEFAULT ARRAY[]::text[],
    approximate_data_subjects bigint
        CHECK (approximate_data_subjects IS NULL OR approximate_data_subjects >= 0),
    personal_data_categories text[] NOT NULL DEFAULT ARRAY[]::text[],
    approximate_records bigint
        CHECK (approximate_records IS NULL OR approximate_records >= 0),
    likely_consequences text CHECK (likely_consequences IS NULL OR length(likely_consequences) BETWEEN 1 AND 2000),
    measures_taken text CHECK (measures_taken IS NULL OR length(measures_taken) BETWEEN 1 AND 2000),
    dpo_contact text CHECK (dpo_contact IS NULL OR length(dpo_contact) BETWEEN 1 AND 2000),
    processor_controller_informed_at timestamptz,
    authority_notification_decision breach_notification_decision NOT NULL DEFAULT 'pending',
    authority_decision_reasoning text
        CHECK (authority_decision_reasoning IS NULL OR length(authority_decision_reasoning) BETWEEN 1 AND 2000),
    authority_decided_by_member_id text,
    authority_decided_at timestamptz,
    authority_notified_at timestamptz,
    authority_notification_ref text
        CHECK (authority_notification_ref IS NULL OR length(authority_notification_ref) BETWEEN 1 AND 160),
    phased_update_refs text[] NOT NULL DEFAULT ARRAY[]::text[],
    delay_reason text CHECK (delay_reason IS NULL OR length(delay_reason) BETWEEN 1 AND 2000),
    data_subjects_notification_decision breach_notification_decision NOT NULL DEFAULT 'pending',
    data_subjects_decision_reasoning text
        CHECK (data_subjects_decision_reasoning IS NULL OR length(data_subjects_decision_reasoning) BETWEEN 1 AND 2000),
    data_subjects_decided_by_member_id text,
    data_subjects_decided_at timestamptz,
    data_subjects_notified_at timestamptz,
    data_subjects_exemption_basis breach_art34_exemption,
    art33_checklist text[] NOT NULL DEFAULT ARRAY[]::text[],
    art34_checklist text[] NOT NULL DEFAULT ARRAY[]::text[],
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, incident_id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    CHECK (authority_notification_decision = 'pending' OR authority_decision_reasoning IS NOT NULL),
    CHECK (data_subjects_notification_decision = 'pending' OR data_subjects_decision_reasoning IS NOT NULL),
    CHECK (authority_notified_at IS NULL OR (aware_at IS NOT NULL AND authority_notified_at >= aware_at)),
    CHECK (
        aware_at IS NULL
        OR authority_notified_at IS NULL
        OR authority_notified_at <= aware_at + interval '72 hours'
        OR delay_reason IS NOT NULL
    ),
    CHECK ((authority_decided_by_member_id IS NULL) = (authority_decided_at IS NULL)),
    CHECK ((data_subjects_decided_by_member_id IS NULL) = (data_subjects_decided_at IS NULL))
);

CREATE TABLE incident_follow_ups (
    workspace_id text NOT NULL,
    incident_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    owner_member_id text NOT NULL,
    due_on date CHECK (due_on IS NULL OR due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    status incident_follow_up_status NOT NULL DEFAULT 'open',
    completed_at timestamptz,
    completed_by_member_id text,
    completion_note text CHECK (completion_note IS NULL OR length(completion_note) BETWEEN 1 AND 2000),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id),
    CHECK ((status = 'completed') = (completed_at IS NOT NULL AND completed_by_member_id IS NOT NULL))
);

CREATE INDEX incident_follow_ups_owner
    ON incident_follow_ups (workspace_id, owner_member_id, status, id DESC);

CREATE INDEX incident_follow_ups_incident
    ON incident_follow_ups (workspace_id, incident_id, id);

CREATE TABLE audit_engagement_incidents (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    incident_id bigint NOT NULL,
    redact_restricted_fields boolean NOT NULL DEFAULT true,
    pinned_by_member_id text NOT NULL,
    pinned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id, incident_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id)
);

CREATE INDEX audit_engagement_incidents_by_incident
    ON audit_engagement_incidents (workspace_id, incident_id, engagement_id);

-- Record incident activity and reviewer reads through the workspace activity trail.
ALTER TABLE access_events
    ADD COLUMN incident_id bigint,
    ADD FOREIGN KEY (workspace_id, incident_id) REFERENCES incidents (workspace_id, id);

CREATE INDEX access_events_incident
    ON access_events (workspace_id, incident_id, id DESC) WHERE incident_id IS NOT NULL;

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
    'incident_engagement_pinned', 'incident_engagement_unpinned', 'audit_incident_read'
));

ALTER TABLE access_events ADD CONSTRAINT access_events_incident_target_check CHECK (
    (kind IN (
        'incident_created', 'incident_updated', 'incident_state_changed',
        'incident_timeline_recorded', 'incident_breach_updated', 'incident_closed',
        'incident_engagement_pinned', 'incident_engagement_unpinned', 'audit_incident_read'
    )) = (incident_id IS NOT NULL)
    AND (
        kind NOT IN ('incident_engagement_pinned', 'incident_engagement_unpinned', 'audit_incident_read')
        OR audit_engagement_id IS NOT NULL
    )
);
