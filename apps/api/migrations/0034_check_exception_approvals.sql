CREATE TYPE check_exception_decision AS ENUM ('approved', 'rejected');
CREATE TYPE check_exception_state AS ENUM ('pending', 'approved', 'rejected', 'expired');

CREATE TABLE check_exception_proposals (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    evidence_revision_digest text NOT NULL,
    owner_member_id text NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    proposed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    proposed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, check_id, id),
    UNIQUE (workspace_id, check_id, evidence_revision_digest),
    UNIQUE (workspace_id, check_id, proposed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest),
    CHECK (expires_at > proposed_at)
);

CREATE TABLE check_exception_decisions (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    exception_id bigint NOT NULL,
    decision check_exception_decision NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    decided_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, check_id, exception_id),
    UNIQUE (workspace_id, check_id, decided_by_member_id, request_id),
    FOREIGN KEY (workspace_id, check_id, exception_id)
        REFERENCES check_exception_proposals (workspace_id, check_id, id)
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
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected'
));


ALTER TABLE access_events ADD CONSTRAINT access_events_check_exception_target_check CHECK (
    kind NOT IN ('check_exception_proposed', 'check_exception_approved', 'check_exception_rejected')
    OR (check_id IS NOT NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL
        AND audit_item_id IS NULL AND control_id IS NULL AND control_revision IS NULL
        AND applicability_statement_id IS NULL)
);
