-- Original report files a tester attached to a finding. The bytes live in private document
-- storage; the row keeps the SHA-256 the server computed over them.
CREATE TABLE external_finding_report_files (
    workspace_id text NOT NULL,
    finding_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
    file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    uploaded_by_member_id text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    -- A report names the file together with the digest it repeats.
    UNIQUE (workspace_id, finding_id, id, content_digest),
    UNIQUE (workspace_id, uploaded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, finding_id) REFERENCES external_findings (workspace_id, id)
);

-- A report either names its stored file or keeps the custodian reference when the report stays
-- with the custodian. A stored file's digest is the one the server computed.
ALTER TABLE external_finding_reports
    ALTER COLUMN document_reference DROP NOT NULL,
    ADD COLUMN file_id bigint,
    ADD COLUMN file_digest text GENERATED ALWAYS AS (
        CASE WHEN file_id IS NOT NULL THEN substr(document_digest, 8) END
    ) STORED,
    ADD FOREIGN KEY (workspace_id, finding_id, file_id, file_digest)
        REFERENCES external_finding_report_files (workspace_id, finding_id, id, content_digest),
    ADD CONSTRAINT external_finding_reports_document_check
        CHECK ((document_reference IS NULL) = (file_id IS NOT NULL));

-- A report file download names the finding, the report and the file it read; the key below lets
-- the foreign key prove the report names that file.
ALTER TABLE external_finding_reports
    ADD CONSTRAINT external_finding_reports_file_key UNIQUE (workspace_id, finding_id, id, file_id);

ALTER TABLE access_events
    ADD COLUMN report_file_id bigint,
    ADD FOREIGN KEY (workspace_id, external_finding_id, audit_item_id, report_file_id)
        REFERENCES external_finding_reports (workspace_id, finding_id, id, file_id);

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
    'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded'
));

ALTER TABLE access_events ADD CONSTRAINT access_events_report_file_target_check CHECK (
    CASE WHEN kind = 'external_report_file_downloaded'
    THEN external_finding_id IS NOT NULL AND audit_item_id IS NOT NULL AND report_file_id IS NOT NULL
         AND check_id IS NULL AND control_id IS NULL AND control_revision IS NULL
         AND applicability_statement_id IS NULL AND policy_id IS NULL AND policy_revision IS NULL
         AND document_id IS NULL AND document_version IS NULL
    ELSE report_file_id IS NULL
    END
);
