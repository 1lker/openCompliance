-- Trust Center access requests (IAN-76): a visitor asks for documents that are published
-- "on request"; an operator approves for a limited time or declines; the visitor opens the
-- documents through a link whose token is stored only as a digest, after accepting the
-- confidentiality terms (NDA) when the workspace has set them. Each download is recorded.

-- Who may download a published document: anyone, or only through an approved request.
ALTER TABLE trust_center_documents
    ADD COLUMN access text NOT NULL DEFAULT 'public' CHECK (access IN ('public', 'on_request'));

-- Every version of the confidentiality terms stays, so an acceptance always cites the text shown.
CREATE TABLE trust_center_nda_versions (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    version integer NOT NULL CHECK (version > 0),
    body text NOT NULL CHECK (length(body) BETWEEN 1 AND 10000),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, version)
);

ALTER TABLE trust_center_settings
    ADD COLUMN nda_version integer,
    ADD COLUMN access_days integer NOT NULL DEFAULT 30 CHECK (access_days BETWEEN 1 AND 365),
    ADD COLUMN frameworks_enabled boolean NOT NULL DEFAULT false,
    ADD FOREIGN KEY (workspace_id, nda_version)
        REFERENCES trust_center_nda_versions (workspace_id, version);

CREATE TABLE trust_center_access_requests (
    workspace_id text NOT NULL REFERENCES workspaces (id),
    id text NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    requester_name text NOT NULL CHECK (length(requester_name) BETWEEN 1 AND 160),
    requester_email text NOT NULL CHECK (length(requester_email) BETWEEN 3 AND 254),
    organisation text NOT NULL CHECK (length(organisation) BETWEEN 1 AND 160),
    purpose text CHECK (length(purpose) BETWEEN 1 AND 2000),
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'declined', 'revoked')),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    decided_by_member_id text,
    decided_at timestamptz,
    decline_reason text CHECK (length(decline_reason) BETWEEN 1 AND 2000),
    expires_at timestamptz,
    token_digest bytea UNIQUE CHECK (octet_length(token_digest) = 32),
    link_issued_at timestamptz,
    nda_version integer,
    nda_accepted_at timestamptz,
    nda_accepted_name text CHECK (length(nda_accepted_name) BETWEEN 1 AND 160),
    revoked_by_member_id text,
    revoked_at timestamptz,
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, nda_version)
        REFERENCES trust_center_nda_versions (workspace_id, version),
    CHECK (CASE status
        WHEN 'pending' THEN num_nonnulls(decided_by_member_id, decided_at, decline_reason,
            expires_at, token_digest, link_issued_at, nda_version, nda_accepted_at) = 0
        WHEN 'declined' THEN num_nonnulls(decided_by_member_id, decided_at) = 2
            AND num_nonnulls(expires_at, token_digest, link_issued_at, nda_version,
                nda_accepted_at) = 0
        ELSE num_nonnulls(decided_by_member_id, decided_at, expires_at, token_digest,
            link_issued_at) = 5 AND decline_reason IS NULL
        END),
    CHECK ((status = 'revoked') = (num_nonnulls(revoked_by_member_id, revoked_at) = 2)),
    CHECK (num_nonnulls(revoked_by_member_id, revoked_at) IN (0, 2)),
    CHECK (num_nonnulls(nda_accepted_at, nda_accepted_name) IN (0, 2)),
    CHECK (nda_accepted_at IS NULL OR nda_version IS NOT NULL)
);

CREATE INDEX trust_center_access_requests_order
    ON trust_center_access_requests (workspace_id, requested_at DESC, id DESC);

-- One open request per address, so a repeated form submission adds nothing.
CREATE UNIQUE INDEX trust_center_access_requests_one_pending
    ON trust_center_access_requests (workspace_id, lower(requester_email))
    WHERE status = 'pending';

-- The documents asked for, and from approval on, the exact version the grant opens.
CREATE TABLE trust_center_access_request_documents (
    workspace_id text NOT NULL,
    request_id text NOT NULL,
    trust_center_document_id text NOT NULL,
    document_id bigint,
    document_version integer,
    content_digest text,
    PRIMARY KEY (workspace_id, request_id, trust_center_document_id),
    FOREIGN KEY (workspace_id, request_id)
        REFERENCES trust_center_access_requests (workspace_id, id) ON DELETE CASCADE,
    FOREIGN KEY (workspace_id, trust_center_document_id)
        REFERENCES trust_center_documents (workspace_id, id),
    FOREIGN KEY (workspace_id, document_id, document_version, content_digest)
        REFERENCES evidence_document_versions (workspace_id, document_id, version, content_digest),
    CHECK (num_nonnulls(document_id, document_version, content_digest) IN (0, 3))
);

-- Every download of a published document: anonymous for a public one, per grant otherwise.
-- Downloads are counted per document version, access request (none for an anonymous public
-- download) and hour, so anonymous requests cannot grow the table by one row per hit.
CREATE TABLE trust_center_document_downloads (
    workspace_id text NOT NULL,
    trust_center_document_id text NOT NULL,
    document_version integer NOT NULL CHECK (document_version > 0),
    access_request_id text,
    hour timestamptz NOT NULL,
    downloads integer NOT NULL CHECK (downloads > 0),
    last_downloaded_at timestamptz NOT NULL CHECK (last_downloaded_at >= hour),
    CONSTRAINT trust_center_document_downloads_bucket UNIQUE NULLS NOT DISTINCT
        (workspace_id, trust_center_document_id, document_version, access_request_id, hour),
    FOREIGN KEY (workspace_id, trust_center_document_id)
        REFERENCES trust_center_documents (workspace_id, id),
    FOREIGN KEY (workspace_id, access_request_id)
        REFERENCES trust_center_access_requests (workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX trust_center_document_downloads_by_request
    ON trust_center_document_downloads (workspace_id, access_request_id)
    WHERE access_request_id IS NOT NULL;
CREATE INDEX trust_center_document_downloads_by_document
    ON trust_center_document_downloads (workspace_id, trust_center_document_id);

-- Operator decisions on a request are Activity events that name the request.
ALTER TABLE access_events
    ADD COLUMN trust_center_access_request_id text,
    ADD FOREIGN KEY (workspace_id, trust_center_access_request_id)
        REFERENCES trust_center_access_requests (workspace_id, id),
    ADD CONSTRAINT access_events_trust_center_access_request_check CHECK (
        (trust_center_access_request_id IS NOT NULL) = (kind IN (
            'trust_center_access_approved', 'trust_center_access_declined',
            'trust_center_access_revoked', 'trust_center_access_link_reissued'))
    );

-- Restate access_events_trust_center_update_check (from 0209): an in-place update may also
-- change who can download the document.
ALTER TABLE access_events DROP CONSTRAINT access_events_trust_center_update_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_trust_center_update_check CHECK (
    CASE WHEN kind = 'trust_center_document_updated' THEN
        trust_center_changed_fields IS NOT NULL
        AND cardinality(trust_center_changed_fields) BETWEEN 1 AND 4
        AND trust_center_changed_fields <@ ARRAY['title', 'summary', 'version', 'access']::text[]
        AND (
            (
                'version' = ANY(trust_center_changed_fields)
                AND trust_center_previous_document_version IS NOT NULL
                AND document_version IS NOT NULL
                AND trust_center_previous_document_version <> document_version
            )
            OR (
                NOT ('version' = ANY(trust_center_changed_fields))
                AND trust_center_previous_document_version IS NULL
            )
        )
    ELSE
        trust_center_changed_fields IS NULL
        AND trust_center_previous_document_version IS NULL
    END
);

-- Restate access_events_kind_check with the exact union of
-- 0254_record_comment_threads.sql (341 kinds) plus the four Trust Center access request
-- decisions (345 kinds).
ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read',
    'evidence_exported', 'oidc_identity_linked', 'github_evidence_captured',
    'github_window_collected', 'github_schedule_configured', 'github_remediation_assigned',
    'github_remediation_verified', 'github_remediation_migrated', 'review_read',
    'review_disposition_recorded', 'review_follow_up_opened', 'review_follow_up_responded',
    'review_follow_up_resolved', 'external_finding_read', 'external_finding_created',
    'external_report_recorded', 'audit_engagement_read', 'audit_engagement_created',
    'audit_engagement_revoked', 'audit_check_read', 'audit_report_read', 'audit_feedback_read',
    'audit_feedback_recorded', 'audit_handoff_exported', 'audit_manual_evidence_read',
    'control_created', 'control_revised', 'control_retired', 'control_scope_unlinked',
    'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected',
    'check_exception_withdrawn', 'check_exception_retest_linked',
    'audit_github_window_sample_pinned', 'control_evidence_requested',
    'control_evidence_submitted', 'control_evidence_submission_reviewed',
    'control_evidence_request_reassigned', 'policy_revision_recorded', 'policy_revision_reviewed',
    'policy_revision_published', 'policy_acknowledgement_assigned', 'policy_acknowledged',
    'member_added', 'member_role_changed', 'example_role_switched', 'document_uploaded',
    'document_downloaded', 'document_access_denied', 'check_draft_generated', 'check_draft_edited',
    'check_draft_approved', 'check_draft_dismissed', 'connector_scope_changed',
    'connector_secret_rotated', 'connector_disconnected', 'connector_reconnected',
    'audit_reviewer_invited', 'audit_reviewer_removed', 'audit_engagement_released',
    'audit_access_extended', 'audit_engagement_completed', 'audit_engagement_reopened',
    'external_report_file_downloaded', 'audit_vendor_read', 'audit_vendor_revisions_read',
    'handoff_signing_key_created', 'handoff_signing_key_rotated', 'github_repository_selected',
    'github_repository_out_of_scope', 'google_workspace_consented', 'google_workspace_collected',
    'google_workspace_disconnected', 'google_schedule_configured', 'google_roster_changed',
    'google_cloud_schedule_configured', 'email_domain_added', 'email_domain_updated',
    'email_domain_removed', 'email_domain_schedule_changed', 'audit_engagement_assurance_set',
    'azure_schedule_configured', 'policy_control_linked', 'policy_control_unlinked',
    'aws_schedule_configured', 'entra_schedule_configured', 'entra_roster_changed',
    'okta_collected', 'okta_roster_changed', 'okta_schedule_configured', 'api_token_created',
    'api_token_revoked', 'api_token_refused', 'api_token_status_read', 'rippling_collected',
    'rippling_schedule_configured', 'audit_engagement_evidence_added',
    'control_evidence_request_due_date_changed', 'custom_rule_created', 'api_token_result_pushed',
    'test_setting_changed', 'risk_acceptance_proposed', 'risk_acceptance_approved',
    'risk_acceptance_rejected', 'risk_acceptance_withdrawn', 'sign_in_throttled',
    'oidc_policy_invalidated', 'dsr_created', 'dsr_updated', 'dsr_identity_updated',
    'dsr_clock_paused', 'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed',
    'dsr_anonymised', 'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated',
    'audit_dsr_read', 'trust_center_document_published', 'trust_center_document_updated',
    'trust_center_document_withdrawn', 'trust_center_settings_updated', 'audit_incident_read',
    'incident_breach_updated', 'incident_closed', 'incident_created', 'incident_engagement_pinned',
    'incident_engagement_unpinned', 'incident_state_changed', 'incident_timeline_recorded',
    'incident_updated', 'change_record_created', 'change_record_submitted',
    'change_record_returned_to_draft', 'change_record_approved', 'change_record_rejected',
    'change_record_implemented', 'change_record_closed', 'change_record_imported',
    'change_record_settings_updated', 'api_token_change_recorded', 'processing_activity_created',
    'processing_activity_revised', 'processing_activity_reviewed', 'processing_dpia_screened',
    'processing_dpia_recorded', 'processing_register_exported', 'audit_processing_export_selected',
    'audit_processing_export_removed', 'audit_processing_export_read', 'vulnerability_created',
    'vulnerability_updated', 'vulnerability_fixed', 'vulnerability_reopened',
    'vulnerability_acceptance_proposed', 'vulnerability_acceptance_approved',
    'vulnerability_acceptance_rejected', 'vulnerability_false_positive_proposed',
    'vulnerability_false_positive_confirmed', 'vulnerability_false_positive_rejected',
    'vulnerability_policy_updated', 'vulnerability_imported', 'vulnerability_reviewer_selected',
    'vulnerability_reviewer_unselected', 'audit_internal_audit_read',
    'audit_management_review_read', 'audit_nonconformity_read', 'governance_cadence_updated',
    'internal_audit_created', 'internal_audit_finding_recorded', 'internal_audit_revised',
    'management_review_completed', 'management_review_created', 'management_review_revised',
    'nonconformity_created', 'nonconformity_effectiveness_reviewed', 'nonconformity_revised',
    'remediation_closed_without_proof', 'installation_identity_confirmed',
    'restore_drill_recorded', 'jumpcloud_connected', 'jumpcloud_disconnected',
    'jumpcloud_collected', 'jumpcloud_schedule_configured', 'supabase_collected',
    'supabase_schedule_configured', 'vercel_collected', 'vercel_schedule_configured',
    'cloudflare_collected', 'cloudflare_schedule_configured', 'netlify_collected',
    'netlify_schedule_configured', 'heroku_connected', 'heroku_disconnected', 'heroku_collected',
    'heroku_schedule_configured', 'render_connected', 'render_disconnected', 'render_collected',
    'render_schedule_configured', 'digitalocean_connected', 'digitalocean_disconnected',
    'digitalocean_collected', 'digitalocean_schedule_configured', 'mongodb_atlas_connected',
    'mongodb_atlas_disconnected', 'mongodb_atlas_collected', 'mongodb_atlas_schedule_configured',
    'intune_collected', 'intune_schedule_configured', 'jamf_pro_collected',
    'jamf_pro_schedule_configured', 'azure_devops_connected', 'azure_devops_disconnected',
    'azure_devops_collected', 'azure_devops_schedule_configured',
    'azure_devops_repository_decided', 'azure_devops_retrospective_approved',
    'bitbucket_connected', 'bitbucket_disconnected', 'bitbucket_collected',
    'bitbucket_schedule_configured', 'bitbucket_repository_decided',
    'bitbucket_retrospective_approved', 'bitbucket_manual_evidence_recorded', 'gitlab_connected',
    'gitlab_disconnected', 'gitlab_collected', 'gitlab_schedule_configured',
    'gitlab_project_decided', 'gitlab_retrospective_approved', 'prowler_scan_imported',
    'prowler_import_settings_updated', 'prowler_framework_suggestion_decided',
    'prowler_scan_source_downloaded', 'crowdstrike_falcon_collected',
    'crowdstrike_falcon_schedule_configured', 'microsoft_defender_endpoint_collected',
    'microsoft_defender_endpoint_schedule_configured', 'policy_distribution_settings_updated',
    'policy_distribution_round_created', 'policy_acknowledgement_reassigned',
    'policy_acknowledgement_reminded', 'policy_audience_group_updated',
    'policy_directory_exclusion_recorded', 'audit_policy_read', 'audit_policy_roster_read',
    'audit_policy_access_denied', 'datadog_collected', 'datadog_schedule_configured',
    'knowbe4_collected', 'knowbe4_schedule_configured', 'onepassword_collected',
    'onepassword_schedule_configured', 'pagerduty_collected', 'pagerduty_schedule_configured',
    'bamboohr_collected', 'bamboohr_schedule_configured', 'deel_collected',
    'deel_schedule_configured', 'iso27001_soa_draft_created', 'iso27001_soa_draft_updated',
    'iso27001_soa_approved', 'iso27001_soa_exported', 'risk_method_updated',
    'risk_treatment_item_created', 'risk_treatment_item_updated', 'risk_treatment_item_cancelled',
    'risk_snapshot_created', 'risk_snapshot_exported', 'isms_objective_recorded',
    'audit_iso27001_soa_selected', 'audit_iso27001_soa_removed', 'audit_iso27001_soa_read',
    'audit_risk_snapshot_selected', 'audit_risk_snapshot_removed', 'audit_risk_snapshot_read',
    'jira_collected', 'jira_schedule_configured', 'linear_collected', 'linear_schedule_configured',
    'kandji_collected', 'kandji_schedule_configured', 'retention_rule_updated',
    'retention_run_completed', 'legal_hold_placed', 'legal_hold_released', 'evidence_redacted',
    'audit_export_restriction_updated', 'audit_record_withdrawn', 'audit_record_access_denied',
    'dsr_erasure_executed', 'scope_entry_first_day_corrected', 'snyk_collected',
    'snyk_schedule_configured', 'people_joins_screening_imported',
    'people_joins_training_imported', 'people_joins_collected', 'framework_requirement_mapped',
    'framework_requirement_unmapped', 'policy_owner_changed', 'risk_revised',
    'notification_email_updated', 'notification_email_removed', 'notification_destination_created',
    'notification_destination_updated', 'notification_destination_removed',
    'notification_destination_secret_rotated', 'notification_settings_updated',
    'notification_delivery_retried', 'risk_closed', 'risk_reopened', 'sophos_central_collected',
    'sophos_central_schedule_configured', 'snowflake_collected', 'snowflake_schedule_configured',
    'custom_rule_revised', 'custom_rule_retired', 'workspace_name_changed',
    'external_finding_updated', 'tenable_vm_collected', 'tenable_vm_schedule_configured',
    'qualys_vmdr_collected', 'qualys_vmdr_schedule_configured', 'ai_assistant_access_changed',
    'ai_assistant_read', 'record_comment_added', 'record_comment_thread_resolved',
    'record_comment_thread_reopened', 'audit_vendor_comments_read', 'trust_center_access_approved',
    'trust_center_access_declined', 'trust_center_access_revoked',
    'trust_center_access_link_reissued'
));
