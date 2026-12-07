-- Collection lifecycle after connector disconnect (IAN-161) and restored-install identity /
-- restore-drill records (IAN-87).

-- IAN-161: track disconnect timestamp when a connector remediation task is closed without proof,
-- allow closing connector_check / github_scheduled_check tasks without proof, and record
-- closed_without_proof in remediation_task_history.
ALTER TABLE remediation_tasks
    ADD COLUMN closed_connector_disconnected_at timestamptz;

ALTER TABLE remediation_tasks
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind = 'github_scheduled_check' AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('review_disposition', 'external_finding')
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        (source_kind IN ('vendor_finding', 'control_review', 'nonconformity')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        (source_kind IN ('connector_check', 'github_scheduled_check')
         AND closure_note IS NOT NULL AND closed_connector_disconnected_at IS NOT NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
    );

ALTER TABLE remediation_task_history
    DROP CONSTRAINT remediation_task_history_kind,
    ADD CONSTRAINT remediation_task_history_kind CHECK (
        (kind = 'assigned' AND owner_member_id IS NOT NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NULL AND note IS NULL)
        OR
        (kind = 'fixed' AND owner_member_id IS NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND note IS NULL)
        OR
        (kind = 'returned' AND owner_member_id IS NULL AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND note IS NOT NULL)
        OR
        (kind = 'verified'
         AND (proof_check_id IS NOT NULL)::int + (fix_document_id IS NOT NULL)::int + (note IS NOT NULL)::int = 1
         AND (fix_document_id IS NULL) = (fix_document_version IS NULL))
        OR
        (kind = 'closed_without_proof' AND owner_member_id IS NULL AND proof_run_id IS NULL
         AND proof_check_id IS NULL AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND note IS NOT NULL)
    );

-- When `provider_name` was disconnected for `workspace`, or NULL while connected.
-- Inventory-managed providers store `disconnected_at` in `connector_inventory`. Slack removes its
-- `slack_connections` row and writes `not_configured` to `connector_health_events` on disconnect.
CREATE FUNCTION connector_disconnected_at(workspace text, provider_name text)
RETURNS timestamptz LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN provider_name IS NULL THEN NULL::timestamptz
        WHEN provider_name = 'slack' THEN (
            SELECT latest.recorded_at
            FROM (
                SELECT state, recorded_at
                FROM connector_health_events
                WHERE workspace_id = workspace AND provider = 'slack'
                ORDER BY id DESC
                LIMIT 1
            ) latest
            WHERE latest.state = 'not_configured'
              AND NOT EXISTS (
                  SELECT 1 FROM slack_connections sc WHERE sc.workspace_id = workspace
              )
        )
        ELSE (
            SELECT inv.disconnected_at
            FROM connector_inventory inv
            WHERE inv.workspace_id = workspace AND inv.provider = provider_name
        )
    END
$$;

-- IAN-87: singleton installation identity (restored databases start paused until confirmed).
CREATE TABLE installation_identity (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    mode text NOT NULL CHECK (mode IN ('production', 'drill', 'unconfirmed')),
    restored_from_backup_at timestamptz CHECK (restored_from_backup_at IS NULL OR isfinite(restored_from_backup_at)),
    source_backup_digest text CHECK (source_backup_digest IS NULL OR source_backup_digest ~ '^[0-9a-f]{64}$'),
    restored_at timestamptz CHECK (restored_at IS NULL OR isfinite(restored_at)),
    confirmed_at timestamptz CHECK (confirmed_at IS NULL OR isfinite(confirmed_at)),
    confirmed_by_member_id text,
    cluster_system_id text,
    database_name text,
    app_origin text,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    CHECK ((mode = 'unconfirmed' AND restored_from_backup_at IS NOT NULL) OR mode IN ('production', 'drill'))
);

-- IAN-87: restore-drill records stored as workspace activity and selectable as control evidence.
CREATE TABLE restore_drills (
    id bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    workspace_id text NOT NULL REFERENCES workspaces (id),
    request_id text NOT NULL CHECK (char_length(request_id) BETWEEN 1 AND 128),
    performed_by_member_id text NOT NULL,
    performed_at timestamptz NOT NULL CHECK (isfinite(performed_at)),
    source_backup_digest text NOT NULL CHECK (source_backup_digest ~ '^[0-9a-f]{64}$'),
    verify_recovery_passed boolean NOT NULL,
    verify_recovery_report jsonb NOT NULL,
    duration_seconds integer NOT NULL CHECK (duration_seconds >= 0),
    notes text CHECK (notes IS NULL OR (char_length(notes) BETWEEN 1 AND 2000 AND btrim(notes) = notes)),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (workspace_id, id),
    UNIQUE (workspace_id, performed_by_member_id, request_id)
);

CREATE INDEX restore_drills_by_workspace_performed
    ON restore_drills (workspace_id, performed_at DESC, id DESC);

CREATE TABLE control_restore_drill_links (
    workspace_id text NOT NULL,
    control_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    control_revision integer NOT NULL CHECK (control_revision > 0),
    restore_drill_id bigint NOT NULL,
    attached_by_member_id text NOT NULL,
    attached_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (workspace_id, control_id, id),
    UNIQUE (workspace_id, control_id, restore_drill_id),
    FOREIGN KEY (workspace_id, control_id) REFERENCES program_controls (workspace_id, id),
    FOREIGN KEY (workspace_id, restore_drill_id) REFERENCES restore_drills (workspace_id, id)
);

CREATE INDEX control_restore_drill_links_by_drill
    ON control_restore_drill_links (workspace_id, restore_drill_id);

ALTER TABLE access_events
    ADD COLUMN restore_drill_id bigint,
    ADD FOREIGN KEY (workspace_id, restore_drill_id)
        REFERENCES restore_drills (workspace_id, id);

ALTER TABLE access_events ADD CONSTRAINT access_events_restore_drill_target_check CHECK (
    (kind = 'restore_drill_recorded') = (restore_drill_id IS NOT NULL)
);

-- Restate access_events_kind_check (from 0156) with every kind on main plus collection lifecycle
-- and recovery events.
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
    'installation_identity_confirmed', 'restore_drill_recorded'));
