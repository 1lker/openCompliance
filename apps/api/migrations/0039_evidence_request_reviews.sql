CREATE TYPE control_evidence_request_review_kind AS ENUM ('accepted', 'follow_up_requested');

ALTER TABLE control_evidence_requests ADD UNIQUE (workspace_id, control_id, id, control_revision);
ALTER TABLE control_evidence_request_submissions
    ADD UNIQUE (workspace_id, control_id, evidence_request_id, control_revision, manual_evidence_id);

CREATE TABLE control_evidence_request_reviews (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    evidence_request_id bigint NOT NULL,
    control_revision integer NOT NULL,
    manual_evidence_id bigint NOT NULL,
    decision control_evidence_request_review_kind NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    reviewed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reviewed_by_member_id text NOT NULL,
    follow_up_request_id bigint,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, control_id, evidence_request_id),
    UNIQUE (workspace_id, control_id, reviewed_by_member_id, request_id),
    UNIQUE (workspace_id, control_id, follow_up_request_id),
    FOREIGN KEY (workspace_id, control_id, evidence_request_id, control_revision, manual_evidence_id)
        REFERENCES control_evidence_request_submissions (workspace_id, control_id, evidence_request_id, control_revision, manual_evidence_id),
    FOREIGN KEY (workspace_id, control_id, follow_up_request_id, control_revision)
        REFERENCES control_evidence_requests (workspace_id, control_id, id, control_revision),
    CHECK ((decision = 'follow_up_requested') = (follow_up_request_id IS NOT NULL)),
    CHECK (follow_up_request_id IS NULL OR follow_up_request_id > evidence_request_id)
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
    'control_evidence_requested', 'control_evidence_submitted', 'control_evidence_submission_reviewed'
));


ALTER TABLE access_events DROP CONSTRAINT access_events_control_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_control_target_check CHECK (
    CASE WHEN kind IN ('control_created', 'control_revised', 'control_evidence_attached',
                      'control_manual_evidence_recorded', 'control_evidence_requested', 'control_evidence_submitted',
                      'control_evidence_submission_reviewed')
    THEN control_id IS NOT NULL
         AND control_revision IS NOT NULL AND control_revision > 0
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND applicability_statement_id IS NULL
    ELSE control_id IS NULL AND control_revision IS NULL
    END
);
