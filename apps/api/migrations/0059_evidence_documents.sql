CREATE TYPE evidence_document_classification AS ENUM ('internal', 'confidential', 'restricted');

CREATE TABLE evidence_documents (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160),
    classification evidence_document_classification NOT NULL,
    owner_member_id text NOT NULL,
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

CREATE INDEX evidence_documents_recent ON evidence_documents (workspace_id, id DESC);

CREATE TABLE evidence_document_versions (
    workspace_id text NOT NULL,
    document_id bigint NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    content_digest text NOT NULL CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
    file_name text NOT NULL CHECK (length(file_name) BETWEEN 1 AND 255),
    uploaded_by_member_id text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, document_id, version),
    UNIQUE (workspace_id, uploaded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id)
);

ALTER TABLE access_events
    ADD COLUMN document_id bigint,
    ADD COLUMN document_version integer,
    ADD FOREIGN KEY (workspace_id, document_id) REFERENCES evidence_documents (workspace_id, id),
    ADD FOREIGN KEY (workspace_id, document_id, document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version);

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
    'member_added', 'member_role_changed',
    'example_role_switched',
    'document_uploaded', 'document_downloaded', 'document_access_denied'
));

ALTER TABLE access_events ADD CONSTRAINT access_events_document_target_check CHECK (
    CASE WHEN kind IN ('document_uploaded', 'document_downloaded')
    THEN document_id IS NOT NULL AND document_version IS NOT NULL
         AND check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    WHEN kind = 'document_access_denied'
    THEN check_id IS NULL AND external_finding_id IS NULL AND audit_engagement_id IS NULL AND audit_item_id IS NULL
         AND control_id IS NULL AND control_revision IS NULL AND applicability_statement_id IS NULL
         AND policy_id IS NULL AND policy_revision IS NULL
    ELSE document_id IS NULL AND document_version IS NULL
    END
);
