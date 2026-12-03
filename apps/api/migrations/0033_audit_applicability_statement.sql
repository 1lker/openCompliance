CREATE TABLE audit_engagement_applicability_statements (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    statement_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, engagement_id),
    UNIQUE (workspace_id, engagement_id, statement_id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, statement_id) REFERENCES program_applicability_statements (workspace_id, id)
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
    'applicability_statement_exported', 'audit_applicability_statement_read'
));

ALTER TABLE access_events
    DROP CONSTRAINT access_events_applicability_statement_target_check,
    ADD CONSTRAINT access_events_applicability_statement_target_check CHECK (
        CASE WHEN kind IN ('applicability_statement_exported', 'audit_applicability_statement_read')
        THEN applicability_statement_id IS NOT NULL
             AND (audit_engagement_id IS NOT NULL) = (kind = 'audit_applicability_statement_read')
             AND check_id IS NULL AND external_finding_id IS NULL AND audit_item_id IS NULL
             AND control_id IS NULL AND control_revision IS NULL
        ELSE applicability_statement_id IS NULL
        END
    ),
    ADD FOREIGN KEY (workspace_id, audit_engagement_id, applicability_statement_id)
        REFERENCES audit_engagement_applicability_statements (workspace_id, engagement_id, statement_id);
