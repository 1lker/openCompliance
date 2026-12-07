-- Data subject requests register (IAN-97):
-- - privacy-minimized request log with separate restricted identifying requester table
-- - statutory GDPR Art. 12(3) / Art. 12(4) deadline clock, extension, ID-verification pauses, permanent late mark
-- - affected Program scope systems, append-only non-PII audit trail, workspace retention settings
-- - audit engagement selection table for read-only pseudonymised external reviewer access

CREATE TABLE data_subject_requests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    requester_ref text NOT NULL CHECK (
        length(requester_ref) BETWEEN 1 AND 64
        AND requester_ref = btrim(requester_ref)
        AND requester_ref ~ '^[A-Za-z0-9_-]+$'
    ),
    received_on date NOT NULL CHECK (received_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    intake_channel text NOT NULL CHECK (
        intake_channel IN ('email', 'web_form', 'support_ticket', 'postal', 'verbal', 'other')
    ),
    processing_role text NOT NULL CHECK (processing_role IN ('controller', 'processor')),
    requester_type text NOT NULL CHECK (
        requester_type IN ('customer_user', 'employee', 'applicant', 'prospect', 'other')
    ),
    request_types text[] NOT NULL CHECK (
        cardinality(request_types) BETWEEN 1 AND 7
        AND request_types <@ ARRAY[
            'access',
            'rectification',
            'erasure',
            'restriction',
            'portability',
            'objection',
            'automated_decision_review'
        ]::text[]
    ),
    summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 2000),
    owner_member_id text NOT NULL CHECK (length(owner_member_id) BETWEEN 1 AND 64),
    identity_verification_status text NOT NULL DEFAULT 'pending' CHECK (
        identity_verification_status IN (
            'not_needed',
            'pending',
            'requested',
            'verified',
            'unable_to_verify'
        )
    ),
    identity_verification_method text CHECK (
        identity_verification_method IS NULL
        OR length(identity_verification_method) BETWEEN 1 AND 2000
    ),
    identity_verified_on date CHECK (
        identity_verified_on IS NULL
        OR identity_verified_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
    ),
    initial_due_on date NOT NULL CHECK (
        initial_due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
        AND initial_due_on >= received_on
    ),
    extension_months integer NOT NULL DEFAULT 0 CHECK (extension_months IN (0, 1, 2)),
    extension_reason text CHECK (
        extension_reason IS NULL OR length(extension_reason) BETWEEN 1 AND 2000
    ),
    extension_notified_on date CHECK (
        extension_notified_on IS NULL
        OR extension_notified_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
    ),
    extended_due_on date CHECK (
        extended_due_on IS NULL
        OR extended_due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
    ),
    step_intake_done boolean NOT NULL DEFAULT true,
    step_verification_done boolean NOT NULL DEFAULT false,
    step_assessment_done boolean NOT NULL DEFAULT false,
    step_execution_done boolean NOT NULL DEFAULT false,
    step_delivery_done boolean NOT NULL DEFAULT false,
    art19_applicable boolean NOT NULL DEFAULT false,
    art19_notice_status text NOT NULL DEFAULT 'not_applicable' CHECK (
        art19_notice_status IN (
            'not_applicable',
            'pending',
            'sent',
            'impossible_or_disproportionate'
        )
    ),
    art19_recipients_note text CHECK (
        art19_recipients_note IS NULL OR length(art19_recipients_note) BETWEEN 1 AND 2000
    ),
    art19_notified_on date CHECK (
        art19_notified_on IS NULL
        OR (
            art19_notified_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
            AND art19_notified_on >= received_on
        )
    ),
    third_party_rights_redacted boolean NOT NULL DEFAULT false,
    outcome text CHECK (
        outcome IS NULL OR outcome IN ('fulfilled', 'partially_fulfilled', 'refused', 'withdrawn')
    ),
    refusal_reason text CHECK (
        refusal_reason IS NULL OR length(refusal_reason) BETWEEN 1 AND 2000
    ),
    refusal_legal_basis text CHECK (
        refusal_legal_basis IS NULL OR length(refusal_legal_basis) BETWEEN 1 AND 2000
    ),
    responded_on date CHECK (
        responded_on IS NULL
        OR (
            responded_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
            AND responded_on >= received_on
        )
    ),
    response_evidence_ref text CHECK (
        response_evidence_ref IS NULL OR length(response_evidence_ref) BETWEEN 1 AND 2000
    ),
    effective_due_on_at_close date CHECK (
        effective_due_on_at_close IS NULL
        OR effective_due_on_at_close BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
    ),
    answered_late boolean NOT NULL DEFAULT false,
    closed_at timestamptz,
    closed_by_member_id text,
    anonymised_at timestamptz,
    anonymised_by_member_id text,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, requester_ref),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (
        (extension_months = 0 AND extension_reason IS NULL AND extension_notified_on IS NULL AND extended_due_on IS NULL)
        OR (
            extension_months IN (1, 2)
            AND extension_reason IS NOT NULL
            AND extension_notified_on IS NOT NULL
            AND extended_due_on IS NOT NULL
            AND extended_due_on > initial_due_on
        )
    ),
    CHECK (
        (closed_at IS NULL AND outcome IS NULL AND responded_on IS NULL AND effective_due_on_at_close IS NULL AND closed_by_member_id IS NULL)
        OR (closed_at IS NOT NULL AND outcome IS NOT NULL AND responded_on IS NOT NULL AND effective_due_on_at_close IS NOT NULL AND closed_by_member_id IS NOT NULL)
    ),
    CHECK (closed_at IS NOT NULL OR answered_late = false),
    CHECK (closed_at IS NULL OR answered_late = (responded_on > effective_due_on_at_close)),
    CHECK (outcome IS DISTINCT FROM 'refused' OR refusal_reason IS NOT NULL),
    CHECK ((anonymised_at IS NULL) = (anonymised_by_member_id IS NULL)),
    CHECK (anonymised_at IS NULL OR closed_at IS NOT NULL)
);

CREATE INDEX data_subject_requests_workspace_recent
    ON data_subject_requests (workspace_id, id DESC);

CREATE INDEX data_subject_requests_workspace_received
    ON data_subject_requests (workspace_id, received_on DESC, id DESC);

-- Once a request is closed, its closure timestamp, response date, frozen deadline and late flag
-- are permanently immutable so a late response stays late forever, including after anonymisation.
CREATE FUNCTION data_subject_requests_lock_closure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.closed_at IS NOT NULL THEN
        IF NEW.closed_at IS DISTINCT FROM OLD.closed_at
            OR NEW.closed_by_member_id IS DISTINCT FROM OLD.closed_by_member_id
            OR NEW.outcome IS DISTINCT FROM OLD.outcome
            OR NEW.responded_on IS DISTINCT FROM OLD.responded_on
            OR NEW.effective_due_on_at_close IS DISTINCT FROM OLD.effective_due_on_at_close
            OR NEW.answered_late IS DISTINCT FROM OLD.answered_late
            OR NEW.received_on IS DISTINCT FROM OLD.received_on
            OR NEW.initial_due_on IS DISTINCT FROM OLD.initial_due_on
            OR NEW.extension_months IS DISTINCT FROM OLD.extension_months
            OR NEW.extended_due_on IS DISTINCT FROM OLD.extended_due_on
        THEN
            RAISE EXCEPTION 'closed data subject request deadline and timeliness fields are immutable';
        END IF;
    END IF;
    IF OLD.answered_late AND NOT NEW.answered_late THEN
        RAISE EXCEPTION 'answered_late cannot be cleared once set';
    END IF;
    IF OLD.anonymised_at IS NOT NULL AND NEW.anonymised_at IS DISTINCT FROM OLD.anonymised_at THEN
        RAISE EXCEPTION 'anonymised_at is immutable once set';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER data_subject_requests_lock_closure
    BEFORE UPDATE ON data_subject_requests
    FOR EACH ROW EXECUTE FUNCTION data_subject_requests_lock_closure();

-- Minimal restricted identifying requester details, kept strictly separate from the register log
-- and physically deleted on anonymisation. Never queried for non-privacy roles or exports.
CREATE TABLE data_subject_request_requesters (
    workspace_id text NOT NULL,
    dsr_id bigint NOT NULL,
    full_name text CHECK (full_name IS NULL OR length(full_name) BETWEEN 1 AND 160),
    contact_email text CHECK (contact_email IS NULL OR length(contact_email) BETWEEN 1 AND 254),
    contact_details text CHECK (contact_details IS NULL OR length(contact_details) BETWEEN 1 AND 2000),
    identifying_notes text CHECK (identifying_notes IS NULL OR length(identifying_notes) BETWEEN 1 AND 2000),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, dsr_id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id) ON DELETE CASCADE,
    CHECK (
        full_name IS NOT NULL
        OR contact_email IS NOT NULL
        OR contact_details IS NOT NULL
        OR identifying_notes IS NOT NULL
    )
);

-- Recorded identity-verification wait pauses (EDPB Guidelines 01/2022).
CREATE TABLE dsr_clock_pauses (
    workspace_id text NOT NULL,
    dsr_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    reason text NOT NULL CHECK (reason IN ('identity_verification_wait')),
    note text CHECK (note IS NULL OR length(note) BETWEEN 1 AND 2000),
    paused_on date NOT NULL CHECK (paused_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    resumed_on date CHECK (
        resumed_on IS NULL
        OR (
            resumed_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
            AND resumed_on >= paused_on
        )
    ),
    paused_days integer GENERATED ALWAYS AS (
        CASE WHEN resumed_on IS NOT NULL THEN (resumed_on - paused_on) END
    ) STORED,
    paused_by_member_id text NOT NULL,
    resumed_by_member_id text,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, dsr_id, id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id) ON DELETE CASCADE,
    CHECK ((resumed_on IS NULL) = (resumed_by_member_id IS NULL))
);

CREATE UNIQUE INDEX dsr_clock_pauses_one_active
    ON dsr_clock_pauses (workspace_id, dsr_id)
    WHERE resumed_on IS NULL;

-- Pause intervals are chronological and non-overlapping so paused days can never be double-counted.
CREATE FUNCTION dsr_clock_pauses_no_overlap() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.paused_on IS DISTINCT FROM OLD.paused_on THEN
        RAISE EXCEPTION 'clock pause start date is immutable';
    END IF;
    IF TG_OP = 'INSERT' AND EXISTS (
        SELECT 1 FROM dsr_clock_pauses p
        WHERE p.workspace_id = NEW.workspace_id
          AND p.dsr_id = NEW.dsr_id
          AND p.id IS DISTINCT FROM NEW.id
          AND p.resumed_on IS NOT NULL
          AND NEW.paused_on < p.resumed_on
    ) THEN
        RAISE EXCEPTION 'clock pause cannot overlap or be backdated into a finished pause';
    END IF;
    IF NEW.resumed_on IS NOT NULL AND EXISTS (
        SELECT 1 FROM dsr_clock_pauses p
        WHERE p.workspace_id = NEW.workspace_id
          AND p.dsr_id = NEW.dsr_id
          AND p.id IS DISTINCT FROM NEW.id
          AND p.resumed_on IS NOT NULL
          AND NEW.paused_on < p.resumed_on
          AND p.paused_on < NEW.resumed_on
    ) THEN
        RAISE EXCEPTION 'clock pause intervals cannot overlap';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER dsr_clock_pauses_no_overlap
    BEFORE INSERT OR UPDATE ON dsr_clock_pauses
    FOR EACH ROW EXECUTE FUNCTION dsr_clock_pauses_no_overlap();

-- Affected systems from Program scope, read-only FK without modifying scope tables.
CREATE TABLE dsr_affected_systems (
    workspace_id text NOT NULL,
    dsr_id bigint NOT NULL,
    scope_entry_id bigint NOT NULL,
    execution_status text NOT NULL DEFAULT 'pending' CHECK (
        execution_status IN ('pending', 'completed', 'not_applicable')
    ),
    completed_on date CHECK (
        completed_on IS NULL
        OR completed_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'
    ),
    note text CHECK (note IS NULL OR length(note) BETWEEN 1 AND 2000),
    PRIMARY KEY (workspace_id, dsr_id, scope_entry_id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, scope_entry_id)
        REFERENCES program_scope_entries (workspace_id, id)
);

-- Append-only non-PII compliance audit trail for each data subject request.
CREATE TABLE dsr_events (
    workspace_id text NOT NULL,
    dsr_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (
        kind IN (
            'created',
            'edited',
            'owner_changed',
            'identity_updated',
            'clock_paused',
            'clock_resumed',
            'deadline_extended',
            'workflow_updated',
            'closed',
            'anonymised',
            'engagement_selected',
            'engagement_removed'
        )
    ),
    actor_member_id text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    detail jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object'),
    PRIMARY KEY (workspace_id, dsr_id, id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX dsr_events_recent
    ON dsr_events (workspace_id, dsr_id, id DESC);

-- Workspace-configurable closed-request retention rule (nullable, no default; due-soon window comes
-- from OPEN_COMPLIANCE_DUE_SOON_DAYS).
CREATE TABLE dsr_workspace_settings (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id),
    retention_days integer CHECK (retention_days IS NULL OR retention_days BETWEEN 1 AND 65535),
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    updated_by_member_id text NOT NULL
);

-- Data subject requests selected for an audit engagement; reviewers read only these, pseudonymised.
CREATE TABLE audit_engagement_data_subject_requests (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    dsr_id bigint NOT NULL,
    selected_by_member_id text NOT NULL,
    selected_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, engagement_id, dsr_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, dsr_id)
        REFERENCES data_subject_requests (workspace_id, id) ON DELETE CASCADE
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
    'trust_center_settings_updated'));
