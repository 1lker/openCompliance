-- Program risk closure & reopen lifecycle, and treatment plan item cancellation (IAN-835).

-- A. Current closure state on program_risks. Closing or reopening a risk preserves its full
-- assessment history and records an immutable lifecycle event below.
ALTER TABLE program_risks
    ADD COLUMN closed_at timestamptz CHECK (closed_at IS NULL OR isfinite(closed_at)),
    ADD COLUMN closed_by_member_id text,
    ADD COLUMN closed_reason text CHECK (closed_reason IS NULL OR length(closed_reason) BETWEEN 1 AND 2000),
    ADD CONSTRAINT program_risks_closure_columns_check
        CHECK (num_nonnulls(closed_at, closed_by_member_id, closed_reason) IN (0, 3)),
    ADD CONSTRAINT program_risks_closed_after_created_check
        CHECK (closed_at IS NULL OR closed_at >= created_at);

-- B. Immutable history of risk close and reopen transitions so History shows every closure and
-- reopen alongside risk revisions.
CREATE TABLE program_risk_lifecycle_events (
    workspace_id text NOT NULL,
    risk_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    risk_revision integer NOT NULL CHECK (risk_revision > 0),
    -- Revision 1 is held by the risk's original record.
    later_risk_revision integer GENERATED ALWAYS AS (NULLIF(risk_revision, 1)) STORED,
    kind text NOT NULL CHECK (kind IN ('closed', 'reopened')),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    recorded_by_member_id text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(recorded_at)),
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 64),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, risk_id, id),
    UNIQUE (workspace_id, recorded_by_member_id, request_id),
    FOREIGN KEY (workspace_id, risk_id) REFERENCES program_risks (workspace_id, id),
    FOREIGN KEY (workspace_id, risk_id, later_risk_revision)
        REFERENCES program_risk_revisions (workspace_id, risk_id, revision)
);

CREATE INDEX program_risk_lifecycle_events_risk
    ON program_risk_lifecycle_events (workspace_id, risk_id, id DESC);

-- C. Soft cancellation of risk treatment plan items (keeps immutable history while removing
-- cancelled items from open/overdue counts and active treatment plan rows).
ALTER TABLE program_risk_treatment_items
    ADD COLUMN cancelled_at timestamptz CHECK (cancelled_at IS NULL OR isfinite(cancelled_at)),
    ADD COLUMN cancelled_by_member_id text,
    ADD COLUMN cancel_request_id text CHECK (cancel_request_id IS NULL OR length(cancel_request_id) BETWEEN 1 AND 64),
    ADD CONSTRAINT program_risk_treatment_items_cancel_actor_request_key
        UNIQUE (workspace_id, cancelled_by_member_id, cancel_request_id),
    ADD CONSTRAINT program_risk_treatment_items_cancel_columns_check
        CHECK (num_nonnulls(cancelled_at, cancelled_by_member_id, cancel_request_id) IN (0, 3)),
    ADD CONSTRAINT program_risk_treatment_items_cancelled_after_created_check
        CHECK (cancelled_at IS NULL OR cancelled_at >= created_at);

-- D. Distinct Workspace Activity events for risk closure, risk reopening, and treatment-item
-- cancellation, linking closure/reopen events to program_risk_lifecycle_events so Activity
-- displays who acted and why, and keeping every kind filterable under Risk.
ALTER TABLE access_events
    ADD COLUMN risk_lifecycle_event_id bigint,
    ADD FOREIGN KEY (workspace_id, risk_id, risk_lifecycle_event_id)
        REFERENCES program_risk_lifecycle_events (workspace_id, risk_id, id);

-- Restate access_events_kind_check with the exact union of every kind on main
-- (0209_trust_center_document_updates.sql) plus 'risk_closed', 'risk_reopened',
-- and 'risk_treatment_item_cancelled'.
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
    'oidc_policy_invalidated',
    'dsr_created', 'dsr_updated', 'dsr_identity_updated', 'dsr_clock_paused',
    'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed', 'dsr_anonymised',
    'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'trust_center_document_published', 'trust_center_document_updated',
    'trust_center_document_withdrawn',
    'trust_center_settings_updated',
    'audit_incident_read', 'incident_breach_updated', 'incident_closed',
    'incident_created', 'incident_engagement_pinned', 'incident_engagement_unpinned',
    'incident_state_changed', 'incident_timeline_recorded', 'incident_updated',
    'change_record_created', 'change_record_submitted', 'change_record_returned_to_draft',
    'change_record_approved', 'change_record_rejected', 'change_record_implemented',
    'change_record_closed', 'change_record_imported', 'change_record_settings_updated',
    'api_token_change_recorded',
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
    'risk_treatment_item_cancelled',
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
    'scope_entry_first_day_corrected',
    'snyk_collected', 'snyk_schedule_configured',
    'people_joins_screening_imported',
    'people_joins_training_imported',
    'people_joins_collected',
    'framework_requirement_mapped', 'framework_requirement_unmapped',
    'policy_owner_changed', 'risk_revised',
    'notification_email_updated', 'notification_email_removed',
    'notification_destination_created', 'notification_destination_updated',
    'notification_destination_removed', 'notification_destination_secret_rotated',
    'notification_settings_updated', 'notification_delivery_retried',
    'risk_closed', 'risk_reopened'
));

-- Restate access_events_risk_acceptance_target_check (from 0201_owner_change_activity.sql):
-- risk close/reopen name the risk and lifecycle event; treatment item cancellation names the risk.
ALTER TABLE access_events DROP CONSTRAINT access_events_risk_acceptance_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_risk_acceptance_target_check CHECK (
    CASE WHEN kind IN (
        'risk_acceptance_proposed',
        'risk_acceptance_approved',
        'risk_acceptance_rejected',
        'risk_acceptance_withdrawn'
    )
    THEN risk_id IS NOT NULL AND risk_acceptance_id IS NOT NULL AND risk_lifecycle_event_id IS NULL
    WHEN kind = 'risk_revised'
    THEN risk_id IS NOT NULL AND risk_acceptance_id IS NULL AND risk_lifecycle_event_id IS NULL
    WHEN kind IN ('risk_closed', 'risk_reopened')
    THEN risk_id IS NOT NULL AND risk_acceptance_id IS NULL AND risk_lifecycle_event_id IS NOT NULL
    WHEN kind = 'risk_treatment_item_cancelled'
    THEN risk_id IS NOT NULL AND risk_acceptance_id IS NULL AND risk_lifecycle_event_id IS NULL
    ELSE risk_id IS NULL AND risk_acceptance_id IS NULL AND risk_lifecycle_event_id IS NULL
    END
);

-- Restate access_events_iso27001_target_check (from 0175_iso27001_isms_readiness.sql) to include
-- risk_treatment_item_cancelled alongside created/updated so audit_item_id names the item ID.
ALTER TABLE access_events DROP CONSTRAINT access_events_iso27001_target_check;
ALTER TABLE access_events ADD CONSTRAINT access_events_iso27001_target_check CHECK (
    kind NOT IN (
        'iso27001_soa_draft_created',
        'iso27001_soa_draft_updated',
        'iso27001_soa_approved',
        'iso27001_soa_exported',
        'risk_method_updated',
        'risk_treatment_item_created',
        'risk_treatment_item_updated',
        'risk_treatment_item_cancelled',
        'risk_snapshot_created',
        'risk_snapshot_exported',
        'isms_objective_recorded',
        'audit_iso27001_soa_selected',
        'audit_iso27001_soa_removed',
        'audit_iso27001_soa_read',
        'audit_risk_snapshot_selected',
        'audit_risk_snapshot_removed',
        'audit_risk_snapshot_read'
    )
    OR (
        check_id IS NULL
        AND external_finding_id IS NULL
        AND control_id IS NULL
        AND control_revision IS NULL
        AND applicability_statement_id IS NULL
        AND policy_id IS NULL
        AND policy_revision IS NULL
        AND document_id IS NULL
        AND document_version IS NULL
        AND (
            (
                kind = 'risk_method_updated'
                AND audit_engagement_id IS NULL
                AND audit_item_id IS NULL
            )
            OR (
                kind IN (
                    'iso27001_soa_draft_created',
                    'iso27001_soa_draft_updated',
                    'iso27001_soa_approved',
                    'iso27001_soa_exported',
                    'risk_treatment_item_created',
                    'risk_treatment_item_updated',
                    'risk_treatment_item_cancelled',
                    'risk_snapshot_created',
                    'risk_snapshot_exported',
                    'isms_objective_recorded'
                )
                AND audit_engagement_id IS NULL
                AND audit_item_id IS NOT NULL
                AND audit_item_id ~ '^[1-9][0-9]*$'
            )
            OR (
                kind IN (
                    'audit_iso27001_soa_selected',
                    'audit_iso27001_soa_removed',
                    'audit_iso27001_soa_read',
                    'audit_risk_snapshot_selected',
                    'audit_risk_snapshot_removed',
                    'audit_risk_snapshot_read'
                )
                AND audit_engagement_id IS NOT NULL
                AND audit_item_id IS NOT NULL
                AND audit_item_id ~ '^[1-9][0-9]*$'
            )
        )
    )
);
