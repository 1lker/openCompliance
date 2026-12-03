CREATE TYPE policy_review_decision AS ENUM ('approved', 'changes_requested');
CREATE TYPE policy_revision_state AS ENUM ('draft', 'approved', 'changes_requested', 'published');

CREATE TABLE program_policies (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id bigint GENERATED ALWAYS AS IDENTITY,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE TABLE program_policy_revisions (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    content text NOT NULL CHECK (length(content) BETWEEN 1 AND 16000),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    created_by_member_id text NOT NULL,
    request_id text,
    PRIMARY KEY (workspace_id, policy_id, revision),
    UNIQUE (workspace_id, policy_id, created_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id) REFERENCES program_policies (workspace_id, id),
    CHECK ((revision = 1) = (request_id IS NULL))
);

CREATE TABLE program_policy_reviews (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    decision policy_review_decision NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    reviewed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    reviewed_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, policy_id, revision),
    UNIQUE (workspace_id, policy_id, revision, decision),
    UNIQUE (workspace_id, policy_id, reviewed_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision) REFERENCES program_policy_revisions (workspace_id, policy_id, revision)
);

CREATE TABLE program_policy_publications (
    workspace_id text NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    approval policy_review_decision NOT NULL DEFAULT 'approved' CHECK (approval = 'approved'),
    published_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    published_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, policy_id, revision),
    UNIQUE (workspace_id, policy_id, published_by_member_id, request_id),
    FOREIGN KEY (workspace_id, policy_id, revision, approval) REFERENCES program_policy_reviews (workspace_id, policy_id, revision, decision)
);

ALTER TABLE access_events
    ADD COLUMN policy_id bigint,
    ADD COLUMN policy_revision integer,
    ADD FOREIGN KEY (workspace_id, policy_id, policy_revision) REFERENCES program_policy_revisions (workspace_id, policy_id, revision);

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
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published'
));


ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
    CASE WHEN kind IN ('policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published')
    THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
    ELSE policy_id IS NULL AND policy_revision IS NULL
    END
);
