-- Operator-confirmed Microsoft Entra ID administrator roster, immutable decision history,
-- cached display names/UPNs from runs, and Workspace Activity event kind.

-- Per-workspace lock row and one-time carry-over sentinel for the retired
-- OPEN_COMPLIANCE_ENTRA_ACCOUNTS server setting.
CREATE TABLE entra_roster_state (
    workspace_id text PRIMARY KEY REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    carried_over_at timestamptz
);

-- Current operator-confirmed administrator roster and active/recorded exclusions.
CREATE TABLE entra_admin_roster (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    object_id text NOT NULL
        CHECK (object_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    decision text NOT NULL CHECK (decision IN ('expected', 'excluded')),
    reason text CHECK (reason IS NULL OR btrim(reason) <> ''),
    expires_on date,
    decided_by_member_id text
        CHECK (decided_by_member_id IS NULL OR length(btrim(decided_by_member_id)) BETWEEN 1 AND 128),
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, object_id),
    CHECK ((decision = 'excluded') = (expires_on IS NOT NULL)),
    CHECK (decision <> 'excluded' OR reason IS NOT NULL),
    CHECK (decided_by_member_id IS NOT NULL
           OR (decision = 'expected' AND reason = 'Carried over from the server setting'))
);

-- Every Microsoft Entra ID administrator roster decision, kept immutably even when a later
-- decision replaces or removes the account's entry in entra_admin_roster. Activity names each
-- decision through its ID.
CREATE TABLE entra_roster_decisions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    object_id text NOT NULL
        CHECK (object_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    decision text NOT NULL CHECK (decision IN ('expected', 'excluded', 'removed')),
    reason text CHECK (reason IS NULL OR btrim(reason) <> ''),
    expires_on date,
    decided_by_member_id text
        CHECK (decided_by_member_id IS NULL OR length(btrim(decided_by_member_id)) BETWEEN 1 AND 128),
    decided_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((decision = 'excluded') = (expires_on IS NOT NULL)),
    CHECK (decision <> 'excluded' OR reason IS NOT NULL),
    CHECK (decided_by_member_id IS NOT NULL
           OR (decision = 'expected' AND reason = 'Carried over from the server setting'))
);

CREATE INDEX entra_roster_decisions_workspace_object
    ON entra_roster_decisions (workspace_id, object_id, id DESC);

-- The latest display name and user principal name an Entra run read for each account, so the
-- roster screen and Activity name people when known instead of bare object IDs.
CREATE TABLE entra_admin_accounts (
    workspace_id text NOT NULL REFERENCES workspaces (id) CHECK (workspace_id <> 'demo'),
    object_id text NOT NULL
        CHECK (object_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    display_name text CHECK (display_name IS NULL OR btrim(display_name) <> ''),
    user_principal_name text CHECK (user_principal_name IS NULL OR btrim(user_principal_name) <> ''),
    read_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, object_id)
);

-- Seed known account display names and UPNs deterministically from runs recorded before this
-- migration.
INSERT INTO entra_admin_accounts (
    workspace_id,
    object_id,
    display_name,
    user_principal_name,
    read_at
)
SELECT DISTINCT ON (seeded.workspace_id, seeded.object_id)
    seeded.workspace_id,
    seeded.object_id,
    seeded.display_name,
    seeded.user_principal_name,
    seeded.read_at
FROM (
    SELECT
        r.workspace_id,
        lower(entry->>'objectId') AS object_id,
        NULLIF(btrim(entry->>'displayName'), '') AS display_name,
        NULLIF(btrim(entry->>'userPrincipalName'), '') AS user_principal_name,
        COALESCE(r.finished_at, statement_timestamp()) AS read_at,
        r.finished_at,
        r.id
    FROM entra_runs r
    CROSS JOIN LATERAL (
        SELECT value AS entry
        FROM jsonb_array_elements(
            CASE
                WHEN jsonb_typeof(r.evidence->'accounts') = 'array'
                THEN r.evidence->'accounts'
                ELSE '[]'::jsonb
            END
        )
        UNION ALL
        SELECT value AS entry
        FROM jsonb_array_elements(
            CASE
                WHEN jsonb_typeof(r.evidence->'otherHolders') = 'array'
                THEN r.evidence->'otherHolders'
                ELSE '[]'::jsonb
            END
        )
    ) AS entries
    WHERE r.evidence IS NOT NULL
      AND r.workspace_id <> 'demo'
      AND jsonb_typeof(entry) = 'object'
      AND lower(entry->>'objectId')
          ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND (
          NULLIF(btrim(entry->>'displayName'), '') IS NOT NULL
          OR NULLIF(btrim(entry->>'userPrincipalName'), '') IS NOT NULL
      )
) AS seeded
ORDER BY
    seeded.workspace_id,
    seeded.object_id,
    seeded.finished_at DESC NULLS LAST,
    seeded.id DESC,
    (seeded.user_principal_name IS NULL) ASC,
    (seeded.display_name IS NULL) ASC
ON CONFLICT (workspace_id, object_id) DO NOTHING;

-- Restate access_events_kind_check (from 0182) with every kind on main plus Microsoft Entra ID
-- roster decision events.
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
    'entra_schedule_configured', 'entra_roster_changed', 'okta_collected', 'okta_roster_changed',
    'okta_schedule_configured', 'api_token_created', 'api_token_revoked', 'api_token_refused',
    'api_token_status_read', 'rippling_collected', 'rippling_schedule_configured',
    'audit_engagement_evidence_added', 'control_evidence_request_due_date_changed',
    'custom_rule_created', 'api_token_result_pushed', 'test_setting_changed',
    'risk_acceptance_proposed', 'risk_acceptance_approved', 'risk_acceptance_rejected',
    'sign_in_throttled', 'oidc_policy_invalidated',
    'dsr_created', 'dsr_updated', 'dsr_identity_updated', 'dsr_clock_paused',
    'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed', 'dsr_anonymised',
    'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'trust_center_document_published', 'trust_center_document_withdrawn',
    'trust_center_settings_updated',
    'audit_incident_read', 'incident_breach_updated', 'incident_closed',
    'incident_created', 'incident_engagement_pinned', 'incident_engagement_unpinned',
    'incident_state_changed', 'incident_timeline_recorded', 'incident_updated',
    'change_record_created', 'change_record_submitted', 'change_record_approved',
    'change_record_rejected', 'change_record_implemented', 'change_record_closed',
    'change_record_imported', 'change_record_settings_updated', 'api_token_change_recorded',
    'processing_activity_created', 'processing_activity_revised', 'processing_activity_reviewed',
    'processing_dpia_screened', 'processing_dpia_recorded', 'processing_register_exported',
    'audit_processing_export_selected', 'audit_processing_export_removed',
    'audit_processing_export_read',
    'vulnerability_created', 'vulnerability_updated', 'vulnerability_fixed',
    'vulnerability_reopened', 'vulnerability_acceptance_proposed',
    'vulnerability_acceptance_approved', 'vulnerability_acceptance_rejected',
    'vulnerability_false_positive_proposed', 'vulnerability_false_positive_confirmed',
    'vulnerability_false_positive_rejected', 'vulnerability_policy_updated',
    'vulnerability_imported', 'vulnerability_reviewer_selected',
    'vulnerability_reviewer_unselected',
    'audit_internal_audit_read', 'audit_management_review_read', 'audit_nonconformity_read',
    'governance_cadence_updated', 'internal_audit_created',
    'internal_audit_finding_recorded', 'internal_audit_revised',
    'management_review_completed', 'management_review_created', 'management_review_revised',
    'nonconformity_created', 'nonconformity_effectiveness_reviewed',
    'nonconformity_revised',
    'remediation_closed_without_proof',
    'installation_identity_confirmed', 'restore_drill_recorded',
    'jumpcloud_connected', 'jumpcloud_disconnected', 'jumpcloud_collected',
    'jumpcloud_schedule_configured',
    'supabase_collected', 'supabase_schedule_configured',
    'vercel_collected', 'vercel_schedule_configured',
    'cloudflare_collected', 'cloudflare_schedule_configured',
    'netlify_collected', 'netlify_schedule_configured',
    'heroku_connected', 'heroku_disconnected', 'heroku_collected', 'heroku_schedule_configured',
    'render_connected', 'render_disconnected', 'render_collected', 'render_schedule_configured',
    'digitalocean_connected', 'digitalocean_disconnected', 'digitalocean_collected',
    'digitalocean_schedule_configured',
    'mongodb_atlas_connected', 'mongodb_atlas_disconnected', 'mongodb_atlas_collected',
    'mongodb_atlas_schedule_configured',
    'intune_collected', 'intune_schedule_configured',
    'jamf_pro_collected', 'jamf_pro_schedule_configured',
    'azure_devops_connected', 'azure_devops_disconnected', 'azure_devops_collected',
    'azure_devops_schedule_configured', 'azure_devops_repository_decided',
    'azure_devops_retrospective_approved',
    'bitbucket_connected', 'bitbucket_disconnected', 'bitbucket_collected',
    'bitbucket_schedule_configured', 'bitbucket_repository_decided',
    'bitbucket_retrospective_approved', 'bitbucket_manual_evidence_recorded',
    'gitlab_connected', 'gitlab_disconnected', 'gitlab_collected',
    'gitlab_schedule_configured', 'gitlab_project_decided', 'gitlab_retrospective_approved',
    'prowler_scan_imported', 'prowler_import_settings_updated',
    'prowler_framework_suggestion_decided', 'prowler_scan_source_downloaded',
    'crowdstrike_falcon_collected', 'crowdstrike_falcon_schedule_configured',
    'microsoft_defender_endpoint_collected', 'microsoft_defender_endpoint_schedule_configured',
    'policy_distribution_settings_updated', 'policy_distribution_round_created',
    'policy_acknowledgement_reassigned', 'policy_acknowledgement_reminded',
    'policy_audience_group_updated', 'policy_directory_exclusion_recorded',
    'audit_policy_read', 'audit_policy_roster_read', 'audit_policy_access_denied',
    'datadog_collected', 'datadog_schedule_configured',
    'knowbe4_collected', 'knowbe4_schedule_configured',
    'onepassword_collected', 'onepassword_schedule_configured',
    'pagerduty_collected', 'pagerduty_schedule_configured',
    'bamboohr_collected', 'bamboohr_schedule_configured',
    'deel_collected', 'deel_schedule_configured',
    'iso27001_soa_draft_created', 'iso27001_soa_draft_updated',
    'iso27001_soa_approved', 'iso27001_soa_exported',
    'risk_method_updated', 'risk_treatment_item_created', 'risk_treatment_item_updated',
    'risk_snapshot_created', 'risk_snapshot_exported', 'isms_objective_recorded',
    'audit_iso27001_soa_selected', 'audit_iso27001_soa_removed', 'audit_iso27001_soa_read',
    'audit_risk_snapshot_selected', 'audit_risk_snapshot_removed', 'audit_risk_snapshot_read',
    'jira_collected', 'jira_schedule_configured',
    'linear_collected', 'linear_schedule_configured',
    'kandji_collected', 'kandji_schedule_configured',
    'retention_rule_updated', 'retention_run_completed',
    'legal_hold_placed', 'legal_hold_released',
    'evidence_redacted', 'audit_export_restriction_updated',
    'audit_record_withdrawn', 'audit_record_access_denied',
    'dsr_erasure_executed',
    'scope_entry_first_day_corrected'
));
