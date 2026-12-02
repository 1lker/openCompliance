CREATE TABLE audit_engagements (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id text NOT NULL DEFAULT gen_random_uuid()::text,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    period_from date NOT NULL,
    period_until date NOT NULL,
    reviewer_member_id text NOT NULL,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    revoked_by_member_id text,
    revoked_at timestamptz,
    request_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (period_from >= DATE '0001-01-01' AND period_from < period_until AND period_until <= DATE '9999-12-31'),
    CHECK (created_by_member_id <> reviewer_member_id),
    CHECK ((revoked_by_member_id IS NULL) = (revoked_at IS NULL))
);

CREATE TABLE audit_engagement_reviewers (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    member_id text NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, member_id) REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);
CREATE INDEX audit_engagement_reviewers_member ON audit_engagement_reviewers (workspace_id, member_id, engagement_id);

CREATE TABLE audit_engagement_checks (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    check_id text NOT NULL,
    evidence_revision_digest text NOT NULL,
    effective_on date NOT NULL CHECK (isfinite(effective_on)),
    PRIMARY KEY (workspace_id, engagement_id, check_id, evidence_revision_digest),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, check_id, evidence_revision_digest)
        REFERENCES review_evidence_receipts (workspace_id, check_id, evidence_revision_digest)
);

CREATE TABLE audit_engagement_reports (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    finding_id text NOT NULL,
    report_id text NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, finding_id, report_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, finding_id, report_id)
        REFERENCES external_finding_reports (workspace_id, finding_id, id)
);

CREATE INDEX review_mutation_requests_revision
    ON review_mutation_requests (workspace_id, check_id, evidence_revision_digest);

ALTER TABLE access_events ADD COLUMN audit_engagement_id text;
ALTER TABLE access_events ADD COLUMN audit_item_id text;
ALTER TABLE access_events ADD FOREIGN KEY (workspace_id, audit_engagement_id) REFERENCES audit_engagements (workspace_id, id);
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
    'audit_check_read', 'audit_report_read'
));
