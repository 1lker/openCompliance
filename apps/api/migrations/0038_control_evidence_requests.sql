CREATE TYPE control_evidence_request_status AS ENUM ('open', 'submitted');

ALTER TABLE control_manual_evidence ADD UNIQUE (workspace_id, control_id, id, control_revision);

CREATE TABLE control_evidence_requests (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    later_control_revision integer GENERATED ALWAYS AS (NULLIF(control_revision, 1)) STORED,
    assignee_member_id text NOT NULL,
    prompt text NOT NULL CHECK (length(prompt) BETWEEN 1 AND 2000),
    due_on date NOT NULL CHECK (due_on BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    requested_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, requested_by_member_id, request_id),
    UNIQUE (workspace_id, control_id, id, control_revision, assignee_member_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, control_id, later_control_revision)
        REFERENCES program_control_revisions (workspace_id, control_id, revision)
);

CREATE TABLE control_evidence_request_submissions (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    control_revision integer NOT NULL,
    manual_evidence_id bigint NOT NULL,
    submitted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    submitted_by_member_id text NOT NULL,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, control_id, evidence_request_id),
    UNIQUE (workspace_id, control_id, submitted_by_member_id, request_id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id, control_revision, submitted_by_member_id)
        REFERENCES control_evidence_requests (workspace_id, control_id, id, control_revision, assignee_member_id),
    FOREIGN KEY (workspace_id, control_id, manual_evidence_id, control_revision)
        REFERENCES control_manual_evidence (workspace_id, control_id, id, control_revision)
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
    'control_evidence_requested', 'control_evidence_submitted'
));


ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
    CASE WHEN kind IN ('control_created', 'control_revised', 'control_evidence_attached',
                      'control_manual_evidence_recorded', 'control_evidence_requested', 'control_evidence_submitted')
    THEN control_id IS NOT NULL
         AND control_revision IS NOT NULL AND control_revision > 0
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND applicability_statement_id IS NULL
    ELSE control_id IS NULL AND control_revision IS NULL
    END
);
