CREATE TABLE policy_acknowledgement_assignments (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    recipient_member_id text NOT NULL,
    revision_digest text NOT NULL CHECK (revision_digest ~ '^sha256:[0-9a-f]{64}$'),
    assigned_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    assigned_by_member_id text NOT NULL,
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, assigned_by_member_id, request_id),
    UNIQUE (workspace_id, id, policy_id, revision, recipient_member_id),
    FOREIGN KEY (workspace_id, policy_id, revision) REFERENCES program_policy_publications (workspace_id, policy_id, revision)
);

CREATE INDEX policy_acknowledgement_assignments_policy_recent
    ON policy_acknowledgement_assignments (workspace_id, policy_id, revision, id DESC);

CREATE TABLE policy_acknowledgement_grants (
    workspace_id text NOT NULL,
    assignment_id bigint NOT NULL,
    policy_id bigint NOT NULL,
    revision integer NOT NULL,
    recipient_member_id text NOT NULL,
    PRIMARY KEY (workspace_id, assignment_id),
    UNIQUE (workspace_id, recipient_member_id, policy_id, revision),
    FOREIGN KEY (workspace_id, assignment_id, policy_id, revision, recipient_member_id)
        REFERENCES policy_acknowledgement_assignments (workspace_id, id, policy_id, revision, recipient_member_id),
    FOREIGN KEY (workspace_id, recipient_member_id)
        REFERENCES workspace_members (workspace_id, member_id) ON DELETE CASCADE
);

CREATE INDEX policy_acknowledgement_grants_member_recent
    ON policy_acknowledgement_grants (workspace_id, recipient_member_id, assignment_id DESC);

CREATE TABLE policy_acknowledgements (
    workspace_id text NOT NULL,
    assignment_id bigint NOT NULL,
    acknowledged_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, assignment_id),
    FOREIGN KEY (workspace_id, assignment_id) REFERENCES policy_acknowledgement_assignments (workspace_id, id)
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
    'policy_acknowledgement_assigned', 'policy_acknowledged'
));


ALTER TABLE access_events DROP CONSTRAINT access_events_policy_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_policy_target_check CHECK (
    CASE WHEN kind IN ('policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged')
    THEN policy_id IS NOT NULL AND policy_revision > 0 AND policy_revision IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
    ELSE policy_id IS NULL AND policy_revision IS NULL
    END
);
