CREATE TABLE check_drafts (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    requested_by_member_id text NOT NULL,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    evidence_revision_digest text NOT NULL CHECK (evidence_revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    model text NOT NULL CHECK (length(model) > 0),
    prompt_version text NOT NULL CHECK (length(prompt_version) > 0),
    sources jsonb NOT NULL CHECK (jsonb_typeof(sources) = 'array'),
    citations jsonb NOT NULL CHECK (jsonb_typeof(citations) = 'array'),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    pending boolean NOT NULL DEFAULT true,
    PRIMARY KEY (workspace_id, check_id, id),
    UNIQUE (workspace_id, requested_by_member_id, request_id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id)
);

CREATE UNIQUE INDEX check_drafts_one_pending ON check_drafts (workspace_id, check_id) WHERE pending;

CREATE TABLE check_draft_events (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    draft_id bigint NOT NULL,
    version integer NOT NULL CHECK (version >= 1),
    action text NOT NULL CHECK (action IN ('generated', 'edited', 'approved', 'dismissed')),
    text text NOT NULL CHECK (length(text) > 0),
    actor_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, check_id, draft_id, version),
    UNIQUE (workspace_id, actor_member_id, request_id),
    CHECK ((version = 1) = (action = 'generated')),
    FOREIGN KEY (workspace_id, check_id, draft_id) REFERENCES check_drafts (workspace_id, check_id, id)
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
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed'
));
