CREATE TYPE audit_feedback_kind AS ENUM ('disposition', 'follow_up', 'response', 'resolution');

CREATE TABLE audit_engagement_feedback (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    check_id text,
    evidence_revision_digest text,
    finding_id text,
    report_id text,
    follow_up_id bigint,
    kind audit_feedback_kind NOT NULL,
    disposition review_recorded_disposition,
    message text CHECK (length(message) BETWEEN 1 AND 2000),
    author_member_id text NOT NULL,
    author_role workspace_role NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, engagement_id, id),
    UNIQUE (workspace_id, engagement_id, author_member_id, request_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, engagement_id, check_id, evidence_revision_digest)
        REFERENCES audit_engagement_checks (workspace_id, engagement_id, check_id, evidence_revision_digest),
    FOREIGN KEY (workspace_id, engagement_id, finding_id, report_id)
        REFERENCES audit_engagement_reports (workspace_id, engagement_id, finding_id, report_id),
    FOREIGN KEY (workspace_id, engagement_id, follow_up_id)
        REFERENCES audit_engagement_feedback (workspace_id, engagement_id, id),
    CHECK ((check_id IS NULL) = (evidence_revision_digest IS NULL)),
    CHECK ((finding_id IS NULL) = (report_id IS NULL)),
    CHECK ((check_id IS NULL) <> (finding_id IS NULL)),
    CHECK ((kind = 'disposition') = (disposition IS NOT NULL)),
    CHECK ((kind IN ('response', 'resolution')) = (follow_up_id IS NOT NULL)),
    CHECK (kind = 'resolution' OR message IS NOT NULL),
    CHECK (
        (kind = 'response' AND author_role = 'operator')
        OR (kind <> 'response' AND author_role = 'reviewer')
    )
);
CREATE INDEX audit_feedback_thread
    ON audit_engagement_feedback (workspace_id, engagement_id, follow_up_id, id)
    WHERE follow_up_id IS NOT NULL;
CREATE UNIQUE INDEX audit_feedback_resolution
    ON audit_engagement_feedback (workspace_id, engagement_id, follow_up_id)
    WHERE kind = 'resolution';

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
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded'
));
