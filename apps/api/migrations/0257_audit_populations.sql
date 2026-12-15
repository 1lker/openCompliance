-- Populations an audit team samples from, and the samples it draws.
--
-- A population is the complete list of one kind of item for an engagement's period (for example
-- every pull request merged in a repository), frozen when the operator generates it: its rows,
-- row count and digest never change. Generating again makes a new version; the old one stays with
-- its samples. Its completeness is recorded when it is generated: complete only when the source
-- covered the whole period, otherwise incomplete with every gap, or unverified when the list is
-- kept by hand and the product cannot show it is complete. Nobody can mark it complete later.
--
-- The operator releases a population to the audit team. Only a member of the audit team draws
-- samples from a released population, by hand or by a recorded random draw (seed, method and
-- population digest are kept so the draw can be repeated). Draws and samples are append-only.

CREATE TABLE audit_engagement_populations (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL CHECK (kind IN ('github_merged_pull_requests', 'people_joined', 'people_left')),
    -- The source within the kind: 'repository:<GitHub repository ID>' or 'people_register'.
    source_key text NOT NULL CHECK (source_key ~ '^(repository:[1-9][0-9]{0,19}|people_register)$'),
    source_label text NOT NULL CHECK (length(source_label) BETWEEN 1 AND 300),
    -- The engagement control this population tests, if the operator named one.
    control_id bigint,
    version integer NOT NULL CHECK (version > 0),
    period_from timestamptz NOT NULL CHECK (isfinite(period_from)),
    period_until timestamptz NOT NULL CHECK (isfinite(period_until)),
    -- The fixed rule that produced the rows, in words.
    rule text NOT NULL CHECK (length(rule) BETWEEN 1 AND 1000),
    row_count integer NOT NULL CHECK (row_count BETWEEN 0 AND 10000),
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    completeness text NOT NULL CHECK (completeness IN ('complete', 'incomplete', 'unverified')),
    -- Every interval of the period the source did not cover: from, until, state, reason.
    gaps jsonb NOT NULL CHECK (jsonb_typeof(gaps) = 'array'),
    generated_by_member_id text NOT NULL CHECK (length(generated_by_member_id) > 0),
    generated_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(generated_at)),
    released_at timestamptz CHECK (isfinite(released_at)),
    released_by_member_id text,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, engagement_id, id),
    UNIQUE NULLS NOT DISTINCT (workspace_id, engagement_id, kind, source_key, control_id, version),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, engagement_id, control_id)
        REFERENCES audit_engagement_controls (workspace_id, engagement_id, control_id),
    CHECK (period_from < period_until),
    CHECK ((released_at IS NULL) = (released_by_member_id IS NULL)),
    CHECK ((completeness = 'incomplete') = (jsonb_array_length(gaps) > 0)),
    CHECK ((kind = 'github_merged_pull_requests') = (source_key LIKE 'repository:%'))
);

CREATE INDEX audit_engagement_populations_engagement
    ON audit_engagement_populations (workspace_id, engagement_id, generated_at DESC, id DESC);

CREATE TABLE audit_engagement_population_rows (
    workspace_id text NOT NULL,
    population_id bigint NOT NULL,
    -- 1-based position in the population's fixed order (oldest first).
    ordinal integer NOT NULL CHECK (ordinal BETWEEN 1 AND 10000),
    -- The item's identity in its source: a check ID for a pull request, a person ID for a person.
    item_key text NOT NULL CHECK (length(item_key) BETWEEN 1 AND 256),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 300),
    occurred_at timestamptz NOT NULL CHECK (isfinite(occurred_at)),
    facts jsonb NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    PRIMARY KEY (workspace_id, population_id, ordinal),
    UNIQUE (workspace_id, population_id, item_key),
    FOREIGN KEY (workspace_id, population_id) REFERENCES audit_engagement_populations (workspace_id, id)
);

CREATE TABLE audit_engagement_population_draws (
    workspace_id text NOT NULL,
    population_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    method text NOT NULL CHECK (method IN ('manual', 'random')),
    -- A random draw's seed and ranking algorithm; a manual pick has neither.
    seed text CHECK (seed ~ '^[A-Za-z0-9_.:-]{1,128}$'),
    algorithm text CHECK (algorithm = 'sha256-rank-v1'),
    -- The population digest the draw was made from.
    population_digest text NOT NULL CHECK (population_digest ~ '^sha256:[0-9a-f]{64}$'),
    size integer NOT NULL CHECK (size BETWEEN 1 AND 10000),
    drawn_by_member_id text NOT NULL CHECK (length(drawn_by_member_id) > 0),
    drawn_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(drawn_at)),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, population_id, id),
    FOREIGN KEY (workspace_id, population_id) REFERENCES audit_engagement_populations (workspace_id, id),
    CHECK ((method = 'random') = (seed IS NOT NULL)),
    CHECK ((method = 'random') = (algorithm IS NOT NULL))
);

CREATE TABLE audit_engagement_population_samples (
    workspace_id text NOT NULL,
    population_id bigint NOT NULL,
    ordinal integer NOT NULL,
    draw_id bigint NOT NULL,
    PRIMARY KEY (workspace_id, population_id, ordinal),
    FOREIGN KEY (workspace_id, population_id, ordinal)
        REFERENCES audit_engagement_population_rows (workspace_id, population_id, ordinal),
    FOREIGN KEY (workspace_id, population_id, draw_id)
        REFERENCES audit_engagement_population_draws (workspace_id, population_id, id)
);

-- Rows, draws and samples are append-only. A population changes only once, when it is released.
CREATE FUNCTION audit_population_append_only() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$;

CREATE TRIGGER audit_engagement_population_rows_append_only
    BEFORE UPDATE OR DELETE ON audit_engagement_population_rows
    FOR EACH ROW EXECUTE FUNCTION audit_population_append_only();
CREATE TRIGGER audit_engagement_population_draws_append_only
    BEFORE UPDATE OR DELETE ON audit_engagement_population_draws
    FOR EACH ROW EXECUTE FUNCTION audit_population_append_only();
CREATE TRIGGER audit_engagement_population_samples_append_only
    BEFORE UPDATE OR DELETE ON audit_engagement_population_samples
    FOR EACH ROW EXECUTE FUNCTION audit_population_append_only();

CREATE FUNCTION audit_population_frozen() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'population % is frozen', OLD.id USING ERRCODE = '55000';
    END IF;
    IF OLD.released_at IS NOT NULL
       OR (to_jsonb(NEW) - 'released_at' - 'released_by_member_id')
          IS DISTINCT FROM (to_jsonb(OLD) - 'released_at' - 'released_by_member_id') THEN
        RAISE EXCEPTION 'population % is frozen', OLD.id USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER audit_engagement_populations_frozen
    BEFORE UPDATE OR DELETE ON audit_engagement_populations
    FOR EACH ROW EXECUTE FUNCTION audit_population_frozen();

-- A population event names the population in audit_item_id.
ALTER TABLE access_events ADD CONSTRAINT access_events_audit_population_target_check CHECK (
    kind NOT IN ('audit_population_generated', 'audit_population_released', 'audit_population_read',
                 'audit_population_exported', 'audit_population_sample_drawn')
    OR (audit_engagement_id IS NOT NULL AND audit_item_id ~ '^[1-9][0-9]*$' AND check_id IS NULL
        AND external_finding_id IS NULL AND applicability_statement_id IS NULL)
);

-- Restate access_events_kind_check with the exact union of
-- 0255_trust_center_access_requests.sql (345 kinds) plus the five population events (350 kinds).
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
    'audit_github_window_sample_pinned', 'control_evidence_requested', 'control_evidence_submitted',
    'control_evidence_submission_reviewed', 'control_evidence_request_reassigned',
    'policy_revision_recorded', 'policy_revision_reviewed', 'policy_revision_published',
    'policy_acknowledgement_assigned', 'policy_acknowledged', 'member_added', 'member_role_changed',
    'example_role_switched', 'document_uploaded', 'document_downloaded', 'document_access_denied',
    'check_draft_generated', 'check_draft_edited', 'check_draft_approved', 'check_draft_dismissed',
    'connector_scope_changed', 'connector_secret_rotated', 'connector_disconnected',
    'connector_reconnected', 'audit_reviewer_invited', 'audit_reviewer_removed',
    'audit_engagement_released', 'audit_access_extended', 'audit_engagement_completed',
    'audit_engagement_reopened', 'external_report_file_downloaded', 'audit_vendor_read',
    'audit_vendor_revisions_read', 'handoff_signing_key_created', 'handoff_signing_key_rotated',
    'github_repository_selected', 'github_repository_out_of_scope', 'google_workspace_consented',
    'google_workspace_collected', 'google_workspace_disconnected', 'google_schedule_configured',
    'google_roster_changed', 'google_cloud_schedule_configured', 'email_domain_added',
    'email_domain_updated', 'email_domain_removed', 'email_domain_schedule_changed',
    'audit_engagement_assurance_set', 'azure_schedule_configured', 'policy_control_linked',
    'policy_control_unlinked', 'aws_schedule_configured', 'entra_schedule_configured',
    'entra_roster_changed', 'okta_collected', 'okta_roster_changed', 'okta_schedule_configured',
    'api_token_created', 'api_token_revoked', 'api_token_refused', 'api_token_status_read',
    'rippling_collected', 'rippling_schedule_configured', 'audit_engagement_evidence_added',
    'control_evidence_request_due_date_changed', 'custom_rule_created', 'api_token_result_pushed',
    'test_setting_changed', 'risk_acceptance_proposed', 'risk_acceptance_approved',
    'risk_acceptance_rejected', 'risk_acceptance_withdrawn', 'sign_in_throttled',
    'oidc_policy_invalidated', 'dsr_created', 'dsr_updated', 'dsr_identity_updated',
    'dsr_clock_paused', 'dsr_clock_resumed', 'dsr_deadline_extended', 'dsr_closed',
    'dsr_anonymised', 'dsr_retention_run', 'dsr_exported', 'dsr_settings_updated', 'audit_dsr_read',
    'trust_center_document_published', 'trust_center_document_updated',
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
    'remediation_closed_without_proof', 'installation_identity_confirmed', 'restore_drill_recorded',
    'jumpcloud_connected', 'jumpcloud_disconnected', 'jumpcloud_collected',
    'jumpcloud_schedule_configured', 'supabase_collected', 'supabase_schedule_configured',
    'vercel_collected', 'vercel_schedule_configured', 'cloudflare_collected',
    'cloudflare_schedule_configured', 'netlify_collected', 'netlify_schedule_configured',
    'heroku_connected', 'heroku_disconnected', 'heroku_collected', 'heroku_schedule_configured',
    'render_connected', 'render_disconnected', 'render_collected', 'render_schedule_configured',
    'digitalocean_connected', 'digitalocean_disconnected', 'digitalocean_collected',
    'digitalocean_schedule_configured', 'mongodb_atlas_connected', 'mongodb_atlas_disconnected',
    'mongodb_atlas_collected', 'mongodb_atlas_schedule_configured', 'intune_collected',
    'intune_schedule_configured', 'jamf_pro_collected', 'jamf_pro_schedule_configured',
    'azure_devops_connected', 'azure_devops_disconnected', 'azure_devops_collected',
    'azure_devops_schedule_configured', 'azure_devops_repository_decided',
    'azure_devops_retrospective_approved', 'bitbucket_connected', 'bitbucket_disconnected',
    'bitbucket_collected', 'bitbucket_schedule_configured', 'bitbucket_repository_decided',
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
    'snyk_schedule_configured', 'people_joins_screening_imported', 'people_joins_training_imported',
    'people_joins_collected', 'framework_requirement_mapped', 'framework_requirement_unmapped',
    'policy_owner_changed', 'risk_revised', 'notification_email_updated',
    'notification_email_removed', 'notification_destination_created',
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
    'trust_center_access_link_reissued', 'audit_population_generated', 'audit_population_released',
    'audit_population_read', 'audit_population_exported', 'audit_population_sample_drawn'
));
