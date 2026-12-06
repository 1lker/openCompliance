-- Custom rules: checks the product has no connector for, which an operator defines and the
-- workspace's own scripts report through an API token. A rule says what it checks, what pass and
-- fail mean and how often a result is expected; a result older than that leaves the rule not
-- reported.
CREATE TABLE custom_rules (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    -- The identifier a script names the rule by. It never changes.
    id text NOT NULL CHECK (length(id) <= 128 AND id ~ '^[a-z0-9]+([.-][a-z0-9]+)*$'),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 160 AND btrim(title) = title),
    description text NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    passes_when text NOT NULL CHECK (length(passes_when) BETWEEN 1 AND 2000),
    fails_when text NOT NULL CHECK (length(fails_when) BETWEEN 1 AND 2000),
    -- How often, in hours, the operator expects a result.
    cadence_hours integer NOT NULL CHECK (cadence_hours > 0),
    created_by_member_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- The request ID the operator's create request carried, for its replay.
    request_id text NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, created_by_member_id, request_id)
);

-- The custom rules a token with the push scope may report results for. A token may report for no
-- other rule.
CREATE TABLE api_token_custom_rules (
    workspace_id text NOT NULL,
    token_id bigint NOT NULL,
    rule_id text NOT NULL,
    PRIMARY KEY (workspace_id, token_id, rule_id),
    FOREIGN KEY (workspace_id, token_id) REFERENCES api_tokens (workspace_id, id),
    FOREIGN KEY (workspace_id, rule_id) REFERENCES custom_rules (workspace_id, id)
);

-- A result a token pushed for a custom rule. Its outcome is the check's status, settled by the
-- coverage rule: a result whose coverage is incomplete or not stated never passes. The token is
-- its source, and its idempotency key makes a repeated push return the same result.
CREATE TABLE custom_rule_results (
    workspace_id text NOT NULL,
    check_id text NOT NULL,
    rule_id text NOT NULL,
    api_token_id bigint NOT NULL,
    idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[a-z0-9_-]{1,64}$'),
    -- SHA-256 of the request as received, so a key sent again with another request is refused.
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 160),
    -- The outcome the script reported, before the coverage rule settled it.
    reported_outcome check_status NOT NULL,
    -- The observation time the script reported. The check's time is the earlier of it and
    -- received_at, so a time in the future cannot keep a rule reported.
    observed_at timestamptz NOT NULL CHECK (
        observed_at >= TIMESTAMPTZ '0001-01-01 00:00:00+00'
        AND observed_at < TIMESTAMPTZ '10000-01-01 00:00:00+00'
    ),
    received_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    coverage text NOT NULL CHECK (coverage IN ('complete', 'incomplete', 'not_stated')),
    coverage_reason text CHECK (length(coverage_reason) BETWEEN 1 AND 2000),
    PRIMARY KEY (workspace_id, check_id),
    UNIQUE (workspace_id, api_token_id, idempotency_key),
    FOREIGN KEY (workspace_id, check_id) REFERENCES checks (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, rule_id) REFERENCES custom_rules (workspace_id, id),
    FOREIGN KEY (workspace_id, api_token_id) REFERENCES api_tokens (workspace_id, id),
    CHECK ((coverage = 'incomplete') = (coverage_reason IS NOT NULL))
);
CREATE INDEX custom_rule_results_latest ON custom_rule_results (workspace_id, rule_id, check_id);

-- Activity names the custom rule an event is about.
ALTER TABLE access_events
    ADD COLUMN custom_rule_id text,
    ADD FOREIGN KEY (workspace_id, custom_rule_id) REFERENCES custom_rules (workspace_id, id);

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
    'api_token_status_read', 'rippling_collected', 'rippling_schedule_configured',
    'audit_engagement_evidence_added', 'control_evidence_request_due_date_changed',
    'custom_rule_created', 'api_token_result_pushed'));

-- Every token event names a token of its own workspace, and only a refusal says why. A pushed
-- result is a token event that also names its rule and its check.
ALTER TABLE access_events DROP CONSTRAINT access_events_api_token_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_api_token_target_check CHECK (
    (kind IN ('api_token_created', 'api_token_revoked', 'api_token_refused',
              'api_token_status_read', 'api_token_result_pushed'))
    = (api_token_id IS NOT NULL)
);
ALTER TABLE access_events ADD CONSTRAINT access_events_custom_rule_target_check CHECK (
    (kind IN ('custom_rule_created', 'api_token_result_pushed')) = (custom_rule_id IS NOT NULL)
);
