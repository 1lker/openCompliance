ALTER TABLE github_collection_runs ADD UNIQUE (workspace_id, id, installation_id, repository_id);

CREATE INDEX github_collection_workspace_completed_recent ON github_collection_runs (workspace_id, id DESC)
    WHERE failure IS NULL;

CREATE TABLE audit_engagement_github_windows (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    collection_run_id bigint NOT NULL,
    installation_id numeric(20, 0) NOT NULL,
    repository_id numeric(20, 0) NOT NULL,
    window_from timestamptz NOT NULL CHECK (isfinite(window_from)),
    window_until timestamptz NOT NULL CHECK (isfinite(window_until)),
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at)),
    population_count bigint NOT NULL CHECK (population_count BETWEEN 0 AND 50),
    PRIMARY KEY (workspace_id, engagement_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, collection_run_id, installation_id, repository_id)
        REFERENCES github_collection_runs (workspace_id, id, installation_id, repository_id),
    CHECK (window_from < window_until)
);

CREATE TABLE audit_engagement_github_population (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    check_id text NOT NULL,
    pull_request numeric(20, 0) NOT NULL CHECK (pull_request BETWEEN 1 AND 18446744073709551615),
    capture_digest text NOT NULL CHECK (capture_digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (workspace_id, engagement_id, check_id),
    UNIQUE (workspace_id, engagement_id, pull_request),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagement_github_windows (workspace_id, engagement_id),
    FOREIGN KEY (workspace_id, check_id) REFERENCES github_change_captures (workspace_id, check_id)
);

CREATE TABLE audit_engagement_github_samples (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    check_id text NOT NULL,
    evidence_revision_digest text NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id, check_id),
    FOREIGN KEY (workspace_id, engagement_id, check_id)
        REFERENCES audit_engagement_github_population (workspace_id, engagement_id, check_id),
    FOREIGN KEY (workspace_id, engagement_id, check_id, evidence_revision_digest)
        REFERENCES audit_engagement_checks (workspace_id, engagement_id, check_id, evidence_revision_digest)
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
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected', 'check_exception_retest_linked', 'audit_github_window_sample_pinned'
));


ALTER TABLE access_events ADD CONSTRAINT access_events_audit_github_window_target_check CHECK (
    kind <> 'audit_github_window_sample_pinned'
    OR (audit_engagement_id IS NOT NULL AND check_id IS NULL AND external_finding_id IS NULL
        AND audit_item_id IS NULL AND control_id IS NULL AND control_revision IS NULL
        AND applicability_statement_id IS NULL)
);
