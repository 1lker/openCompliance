-- Each workspace signs its audit handoff packages with an Ed25519 key generated on this server.
-- The private key is stored only sealed with a key derived from the server encryption secret;
-- retired keys keep their public part so packages they signed still verify.
CREATE TABLE handoff_signing_keys (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    fingerprint text NOT NULL,
    sealed_private_key bytea NOT NULL,
    -- The operator who created or rotated in the key; NULL when the server created the
    -- workspace's first key for an export.
    created_by_member_id text,
    -- The export the server created the key for, set in that export's transaction.
    created_by_export_id bigint,
    request_id text,
    activated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    retired_at timestamptz,
    retired_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (created_by_member_id IS NULL OR (created_by_export_id IS NULL AND request_id IS NOT NULL)),
    CHECK ((retired_at IS NULL) = (retired_by_member_id IS NULL))
);

CREATE UNIQUE INDEX handoff_signing_keys_active
    ON handoff_signing_keys (workspace_id) WHERE retired_at IS NULL;

-- Every package exported: who, when, the SHA-256 of its signed manifest, the size of the package
-- file, the key that signed it and where the engagement stood.
CREATE TABLE audit_handoff_exports (
    workspace_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    engagement_id text NOT NULL,
    exported_by_member_id text NOT NULL,
    exported_at timestamptz NOT NULL,
    package_digest text NOT NULL CHECK (package_digest ~ '^[0-9a-f]{64}$'),
    package_size bigint NOT NULL CHECK (package_size > 0),
    signing_key_id bigint NOT NULL,
    engagement_state text NOT NULL CHECK (engagement_state IN ('completed', 'revoked', 'open')),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, signing_key_id) REFERENCES handoff_signing_keys (workspace_id, id)
);

CREATE INDEX audit_handoff_exports_engagement
    ON audit_handoff_exports (workspace_id, engagement_id, exported_at DESC, id DESC);

ALTER TABLE handoff_signing_keys
    ADD FOREIGN KEY (workspace_id, created_by_export_id)
    REFERENCES audit_handoff_exports (workspace_id, id);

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
    'external_report_file_downloaded',
    'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated'
));
