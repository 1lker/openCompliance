-- Unify GitHub remediation tasks onto the shared connector_check path (IAN-837 / 590-2):
-- - Scope github.change-approval connector_check_records.target_id to <repo_key>#<pr_number>
--   so a later passing PR never auto-closes or blocks an unrelated failed PR in the same repo.
-- - Migrate every existing github_scheduled_check task into source_kind = 'connector_check',
--   preserving owner, due date, verification state, proof links, and history without inventing
--   severities or due dates, and record a workspace activity event per migrated task.
-- - Allow check_exception_retests to link verified connector_check remediation tasks (with or
--   without a scheduled proof_run_id).

-- 1. Backfill github.change-approval connector_check_records to PR-scoped target_id (<repo>#<pr>).
UPDATE connector_check_records r
SET target_id = r.target_id || '#' || pr.number,
    record = jsonb_set(r.record, '{target,id}', to_jsonb(r.target_id || '#' || pr.number), false)
FROM (
    SELECT r2.workspace_id,
           r2.check_id,
           COALESCE(
               CASE WHEN jsonb_typeof(r2.record->'run'->'requestedScope') = 'array'
                     AND jsonb_array_length(r2.record->'run'->'requestedScope') = 1
                     AND jsonb_typeof(r2.record->'run'->'requestedScope'->0) = 'string'
                    THEN substring(r2.record->'run'->'requestedScope'->>0 FROM '#([1-9][0-9]*)$')
               END,
               CASE WHEN c.record IS NOT NULL AND (c.record->>'pullRequest') ~ '^[1-9][0-9]*$'
                    THEN c.record->>'pullRequest'
               END
           ) AS number
    FROM connector_check_records r2
    LEFT JOIN github_change_captures c
      ON (c.workspace_id, c.check_id) = (r2.workspace_id, r2.check_id)
    WHERE r2.provider = 'github'
      AND r2.rule_id = 'github.change-approval'
      AND r2.target_id NOT LIKE '%#%'
) pr
WHERE (r.workspace_id, r.check_id) = (pr.workspace_id, pr.check_id)
  AND pr.number IS NOT NULL
  AND length(r.target_id || '#' || pr.number) <= 256;

-- 2. Keep any existing connector_check tasks for github.change-approval aligned with the new
--    PR-scoped connector_check_subject and realign first_failure_check_id to the earliest
--    failed capture of the same PR-scoped target (never leaving cross-PR pointers).
UPDATE remediation_tasks task
SET source_id = connector_check_subject(task.workspace_id, task.failure_check_id),
    first_failure_check_id = COALESCE(
        (
            SELECT earlier.id
            FROM connector_check_records earlier_record
            JOIN checks earlier
              ON (earlier.workspace_id, earlier.id) = (earlier_record.workspace_id, earlier_record.check_id)
            JOIN checks failure
              ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_check_id)
            WHERE (earlier_record.workspace_id, earlier_record.provider, earlier_record.rule_id, earlier_record.target_id)
                = (record.workspace_id, record.provider, record.rule_id, record.target_id)
              AND earlier.tombstoned_at IS NULL
              AND earlier.status = 'failed'
              AND (earlier.checked_at, earlier.id) <= (failure.checked_at, failure.id)
              AND connector_check_fixed_by(task.workspace_id, earlier.id) IS NULL
            ORDER BY earlier.checked_at, earlier.id
            LIMIT 1
        ),
        task.failure_check_id
    )
FROM connector_check_records record
WHERE task.source_kind = 'connector_check'
  AND (record.workspace_id, record.check_id) = (task.workspace_id, task.failure_check_id)
  AND record.provider = 'github'
  AND record.rule_id = 'github.change-approval'
  AND connector_check_subject(task.workspace_id, task.failure_check_id) IS NOT NULL;

-- 3. Restate remediation_tasks constraints (from 0183_dsr_remediation_tasks.sql) so migrated
--    connector_check rows (carrying failure_run_id IS NOT NULL) preserve nullable severity / due_on
--    and any scheduled-run proof verification without inventing severities or due dates.
ALTER TABLE remediation_tasks
    ADD UNIQUE (workspace_id, id, failure_check_id),
    DROP CONSTRAINT remediation_tasks_source,
    ADD CONSTRAINT remediation_tasks_source CHECK (
        (source_kind = 'github_scheduled_check'
         AND failure_run_id IS NOT NULL AND failure_check_id IS NOT NULL AND source_id = failure_check_id)
        OR
        (source_kind = 'connector_check'
         AND failure_check_id IS NOT NULL
         AND (failure_run_id IS NOT NULL OR due_on IS NOT NULL))
        OR
        (source_kind IN (
            'review_disposition',
            'external_finding',
            'vendor_finding',
            'control_review',
            'nonconformity',
            'data_subject_request'
         )
         AND failure_run_id IS NULL AND failure_check_id IS NULL AND due_on IS NOT NULL)
    ),
    DROP CONSTRAINT remediation_tasks_severity,
    ADD CONSTRAINT remediation_tasks_severity CHECK (
        ((source_kind IN ('github_scheduled_check', 'data_subject_request')
          OR (source_kind = 'connector_check' AND failure_run_id IS NOT NULL))
         AND severity IS NULL AND default_due_on IS NULL AND due_reason IS NULL)
        OR
        (source_kind NOT IN ('github_scheduled_check', 'data_subject_request')
         AND NOT (source_kind = 'connector_check' AND failure_run_id IS NOT NULL)
         AND severity IS NOT NULL AND default_due_on IS NOT NULL
         AND (due_on = default_due_on OR due_reason IS NOT NULL))
    ),
    DROP CONSTRAINT remediation_tasks_closure,
    ADD CONSTRAINT remediation_tasks_closure CHECK (
        (proof_check_id IS NULL AND proof_run_id IS NULL AND fix_document_id IS NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL AND verified_by IS NULL AND verified_at IS NULL)
        OR
        (source_kind IN ('github_scheduled_check', 'connector_check')
         AND proof_run_id IS NOT NULL AND proof_check_id IS NOT NULL
         AND fix_document_id IS NULL AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NOT NULL AND verified_at IS NOT NULL)
        OR
        ((source_kind IN ('review_disposition', 'external_finding', 'vendor_finding', 'data_subject_request')
          OR (source_kind = 'connector_check'
              AND starts_with(source_id, '["github", "github.change-approval", ')))
         AND fix_document_id IS NOT NULL AND fix_document_version IS NOT NULL AND closure_note IS NULL
         AND closed_connector_disconnected_at IS NULL
         AND proof_run_id IS NULL AND proof_check_id IS NULL
         AND fixed_by IS NOT NULL AND fixed_at IS NOT NULL
         AND (verified_by IS NULL) = (verified_at IS NULL)
         AND (verified_at IS NULL OR verified_at >= fixed_at))
        OR
        ((source_kind IN ('vendor_finding', 'control_review', 'nonconformity', 'data_subject_request')
          OR (source_kind = 'connector_check'
              AND starts_with(source_id, '["github", "github.change-approval", ')))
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
        OR
        (source_kind = 'connector_check'
         AND proof_check_id IS NOT NULL AND proof_run_id IS NULL
         AND fix_document_id IS NULL AND fix_document_version IS NULL
         AND closure_note IS NULL AND closed_connector_disconnected_at IS NULL
         AND fixed_by IS NULL AND fixed_at IS NULL
         AND verified_by IS NULL AND verified_at IS NOT NULL)
    );

-- 4. Allow check_exception_retests to link both scheduled-run proofs (proof_run_id NOT NULL) and
--    connector_check proofs resolved from a later complete passing check (proof_run_id NULL).
DO $$
DECLARE name text;
BEGIN
    FOR name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'check_exception_retests'::regclass AND contype = 'f'
          AND pg_get_constraintdef(oid) LIKE '%(workspace_id, remediation_id, check_id, proof_run_id, proof_check_id)%'
    LOOP
        EXECUTE format('ALTER TABLE check_exception_retests DROP CONSTRAINT %I', name);
    END LOOP;
END $$;

ALTER TABLE check_exception_retests
    ALTER COLUMN proof_run_id DROP NOT NULL,
    ADD CONSTRAINT check_exception_retests_proof_distinct CHECK (proof_check_id <> check_id),
    ADD FOREIGN KEY (workspace_id, remediation_id, check_id)
        REFERENCES remediation_tasks (workspace_id, id, failure_check_id),
    ADD FOREIGN KEY (workspace_id, proof_run_id, proof_check_id)
        REFERENCES github_scheduled_check_run_checks (workspace_id, run_id, check_id);

-- 5. Restate access_events_kind_check with the exact union of 0216_check_exception_withdrawal.sql
--    (320 kinds) plus 'github_remediation_migrated' (321 kinds).
ALTER TABLE access_events DROP CONSTRAINT access_events_kind_check;
ALTER TABLE access_events ADD CHECK (kind IN (
    'access_issued', 'access_revoked', 'signed_in', 'signed_out', 'evidence_read',
    'evidence_exported', 'oidc_identity_linked', 'github_evidence_captured',
    'github_window_collected', 'github_schedule_configured', 'github_remediation_assigned',
    'github_remediation_verified', 'github_remediation_migrated',
    'review_read', 'review_disposition_recorded',
    'review_follow_up_opened', 'review_follow_up_responded', 'review_follow_up_resolved',
    'external_finding_read', 'external_finding_created', 'external_report_recorded',
    'audit_engagement_read', 'audit_engagement_created', 'audit_engagement_revoked',
    'audit_check_read', 'audit_report_read', 'audit_feedback_read', 'audit_feedback_recorded',
    'audit_handoff_exported', 'audit_manual_evidence_read', 'control_created', 'control_revised',
    'control_evidence_attached', 'control_manual_evidence_recorded',
    'applicability_statement_exported', 'audit_applicability_statement_read',
    'check_exception_proposed', 'check_exception_approved', 'check_exception_rejected',
    'check_exception_withdrawn',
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

-- 6. Move every existing github_scheduled_check task into connector_check while keeping owner,
--    due date, state, proof links, and history intact, align first_failure_check_id to the
--    earliest failure of the same PR-scoped target, and record one Activity entry per task.
WITH migrated AS (
    UPDATE remediation_tasks task
    SET source_kind = 'connector_check',
        source_id = COALESCE(
            connector_check_subject(task.workspace_id, task.failure_check_id),
            jsonb_build_array('github', 'github.change-approval', task.failure_check_id)::text
        ),
        first_failure_check_id = COALESCE(
            (
                SELECT earlier.id
                FROM connector_check_records record
                JOIN connector_check_records earlier_record
                  ON (earlier_record.workspace_id, earlier_record.provider, earlier_record.rule_id, earlier_record.target_id)
                   = (record.workspace_id, record.provider, record.rule_id, record.target_id)
                JOIN checks earlier
                  ON (earlier.workspace_id, earlier.id) = (earlier_record.workspace_id, earlier_record.check_id)
                JOIN checks failure
                  ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_check_id)
                WHERE (record.workspace_id, record.check_id) = (task.workspace_id, task.failure_check_id)
                  AND earlier.tombstoned_at IS NULL
                  AND earlier.status = 'failed'
                  AND (earlier.checked_at, earlier.id) <= (failure.checked_at, failure.id)
                  AND connector_check_fixed_by(task.workspace_id, earlier.id) IS NULL
                ORDER BY earlier.checked_at, earlier.id
                LIMIT 1
            ),
            task.failure_check_id
        )
    WHERE task.source_kind = 'github_scheduled_check'
    RETURNING task.workspace_id,
              task.failure_check_id,
              COALESCE(task.assigned_by, task.opened_by) AS actor_member_id
)
INSERT INTO access_events (workspace_id, member_id, kind, check_id)
SELECT workspace_id, actor_member_id, 'github_remediation_migrated', failure_check_id
FROM migrated;

-- 7. Deduplicate open connector_check tasks that now share one PR-scoped github.change-approval
--    subject (for example when the same PR was captured under two distinct check_ids before 0217).
--    Keep the oldest open task and move all history entries and request receipts onto it.
CREATE TEMP TABLE _mig_0217_duplicate_open_tasks AS
WITH ranked AS (
    SELECT workspace_id,
           id,
           first_value(id) OVER (
               PARTITION BY workspace_id, source_kind, source_id
               ORDER BY opened_at ASC, id ASC
           ) AS keep_id,
           row_number() OVER (
               PARTITION BY workspace_id, source_kind, source_id
               ORDER BY opened_at ASC, id ASC
           ) AS rn
    FROM remediation_tasks
    WHERE source_kind = 'connector_check'
      AND starts_with(source_id, '["github", "github.change-approval", ')
      AND verified_at IS NULL
      AND connector_check_fixed_by(workspace_id, failure_check_id) IS NULL
)
SELECT workspace_id, keep_id, id AS drop_id
FROM ranked
WHERE rn > 1;

UPDATE remediation_task_history history
SET task_id = dup.keep_id
FROM _mig_0217_duplicate_open_tasks dup
WHERE (history.workspace_id, history.task_id) = (dup.workspace_id, dup.drop_id);

UPDATE remediation_task_requests req
SET task_id = dup.keep_id
FROM _mig_0217_duplicate_open_tasks dup
WHERE (req.workspace_id, req.task_id) = (dup.workspace_id, dup.drop_id);

DELETE FROM remediation_tasks task
USING _mig_0217_duplicate_open_tasks dup
WHERE (task.workspace_id, task.id) = (dup.workspace_id, dup.drop_id);

DROP TABLE _mig_0217_duplicate_open_tasks;
