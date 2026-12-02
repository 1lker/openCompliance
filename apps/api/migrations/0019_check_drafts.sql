CREATE TABLE check_drafts (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    evidence_revision_digest text NOT NULL CHECK (evidence_revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    observation jsonb NOT NULL CHECK (jsonb_typeof(observation) = 'object'),
    model text NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
    prompt_template text NOT NULL,
    prompt_digest text NOT NULL CHECK (prompt_digest ~ '^sha256:[0-9a-f]{64}$'),
    lease_token text,
    lease_until timestamptz,
    generated_text text CHECK (octet_length(generated_text) BETWEEN 1 AND 2048),
    generated_at timestamptz,
    PRIMARY KEY (workspace_id, check_id, id),
    UNIQUE (workspace_id, check_id, requested_by, request_id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id),
    CHECK (
        (generated_text IS NULL AND generated_at IS NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (generated_text IS NOT NULL AND generated_at IS NOT NULL AND lease_token IS NULL AND lease_until IS NULL)
    )
);

CREATE TYPE check_draft_action AS ENUM ('edit', 'accept', 'reject');

CREATE TABLE check_draft_decisions (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    draft_id bigint NOT NULL,
    version integer NOT NULL CHECK (version BETWEEN 1 AND 21),
    action check_draft_action NOT NULL CHECK (action <> 'edit' OR version <= 20),
    text text NOT NULL CHECK (octet_length(text) BETWEEN 1 AND 2048),
    actor_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, check_id, draft_id, version),
    UNIQUE (workspace_id, check_id, draft_id, actor_member_id, request_id),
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
    'audit_handoff_exported', 'check_draft_generated', 'check_draft_decided'
));
