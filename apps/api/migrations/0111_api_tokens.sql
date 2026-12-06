-- API tokens: credentials a workspace administrator issues to a script or internal tool. A token
-- reaches only the token routes its scopes name, and stops working at its expiry or once it is
-- revoked. The token's value is shown once, when it is created; the server keeps its public part
-- and a keyed SHA-256 digest of its secret part, never the value.
CREATE TABLE api_tokens (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    id bigint GENERATED ALWAYS AS IDENTITY,
    -- The public part of the value, by which a presented token is found. It may be shown.
    public_id text NOT NULL UNIQUE CHECK (public_id ~ '^[0-9a-f]{16}$'),
    secret_digest bytea NOT NULL CHECK (octet_length(secret_digest) = 32),
    name text NOT NULL CHECK (name <> '' AND btrim(name) = name),
    -- The server grants a token only the scopes it knows: one a later release added grants
    -- nothing here.
    scopes text[] NOT NULL CHECK (
        cardinality(scopes) > 0 AND array_to_string(scopes, ',') ~ '^[a-z_]+(,[a-z_]+)*$'
    ),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    -- The request ID the administrator's create request carried, for its replay.
    request_id text NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    revoked_by_member_id text,
    -- The current rate-limit window: when it started and how many requests it has counted.
    window_started_at timestamptz,
    window_requests integer NOT NULL DEFAULT 0 CHECK (window_requests >= 0),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id),
    CHECK (expires_at > created_at),
    CHECK ((revoked_at IS NULL) = (revoked_by_member_id IS NULL))
);
CREATE INDEX api_tokens_newest ON api_tokens (workspace_id, id DESC);

-- Activity names the token an event is about, and why a token was refused.
ALTER TABLE access_events
    ADD COLUMN api_token_id bigint,
    ADD COLUMN api_token_refusal text
        CHECK (api_token_refusal IN ('expired', 'revoked', 'out_of_scope')),
    ADD FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id);

ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read',
    'evidence_exported', 'oidc_identity_linked', 'github_evidence_captured',
    'github_window_collected', 'github_schedule_configured', 'github_remediation_assigned',
    'github_remediation_verified', 'review_read', 'review_disposition_recorded',
    'review_follow_up_opened', 'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded',
    'audit_engagement_read', 'audit_engagement_created', 'audit_engagement_revoked',
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded',
    'audit_handoff_exported', 'audit_manual_evidence_read', 'control_created', 'control_revised',
    'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected',
    'check_exception_retest_linked', 'audit_github_window_sample_pinned',
    'control_evidence_requested', 'control_evidence_submitted',
    'control_evidence_submission_reviewed', 'control_evidence_request_reassigned',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged', 'member_added',
    'member_role_changed', 'example_role_switched', 'document_uploaded', 'document_downloaded',
    'document_access_denied', 'check_draft_generated', 'check_draft_edited',
    'check_draft_approved', 'check_draft_dismissed', 'connector_scope_changed',
    'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded', 'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated', 'github_repository_selected',
    'github_repository_out_of_scope', 'google_workspace_consented', 'google_workspace_collected',
    'google_workspace_disconnected', 'google_schedule_configured', 'google_roster_changed',
    'google_cloud_schedule_configured', 'email_domain_added', 'email_domain_removed',
    'email_domain_schedule_changed', 'audit_engagement_assurance_set', 'azure_schedule_configured',
    'policy_control_linked', 'policy_control_unlinked', 'aws_schedule_configured',
    'entra_schedule_configured', 'okta_collected', 'okta_roster_changed',
    'okta_schedule_configured', 'api_token_created', 'api_token_revoked', 'api_token_refused',
    'api_token_status_read'));

-- Every token event names a token of its own workspace, and only a refusal says why.
ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check CHECK (
    (kind IN ('api_token_created', 'api_token_revoked', 'api_token_refused',
              'api_token_status_read'))
    = (api_token_id IS NOT NULL)
);
ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_reason_check CHECK (
    (kind = 'api_token_refused') = (api_token_refusal IS NOT NULL)
);
