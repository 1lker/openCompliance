-- Requests an audit team makes of the organization during an engagement.
--
-- A member of the audit team (or an operator, for a list the auditor sent another way) asks for
-- something: a title, what is needed, optionally the engagement control or the population sample it
-- is about, and the auditor's due date. Requests imported from a list carry the list's key, so a
-- second import of the same list adds nothing twice.
--
-- The organization's side is internal: an owner, an internal due date and an internal thread the
-- audit team never reads. An operator prepares an answer (a note, a reference, a document version);
-- another operator sends it, or the preparer sends it themselves when they are the only operator
-- and says so. Until it is sent, the audit team sees neither the answer nor its attachment. The
-- audit team accepts a sent answer or returns it with a reason; earlier answers stay in the history.
-- Answers and messages are append-only; an answer changes only by being sent, discarded unsent, or
-- decided.

CREATE TABLE audit_engagement_requests (
    workspace_id text NOT NULL,
    engagement_id text NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    -- Position within the engagement, shown as R-<number>.
    number integer NOT NULL CHECK (number BETWEEN 1 AND 100000),
    title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    detail text NOT NULL CHECK (length(detail) <= 4000),
    control_id bigint,
    population_id bigint,
    sample_ordinal integer,
    auditor_due_on date,
    owner_member_id text CHECK (length(owner_member_id) > 0),
    internal_due_on date,
    state text NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'in_review', 'submitted', 'returned', 'accepted', 'withdrawn')),
    -- The key of the row in an imported list, unique within the engagement.
    import_key text CHECK (length(import_key) BETWEEN 1 AND 100),
    requested_by_member_id text NOT NULL CHECK (length(requested_by_member_id) > 0),
    requested_by_role workspace_role NOT NULL CHECK (requested_by_role IN ('operator', 'reviewer')),
    requested_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(requested_at)),
    state_changed_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(state_changed_at)),
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, engagement_id, id),
    UNIQUE (workspace_id, engagement_id, number),
    UNIQUE (workspace_id, engagement_id, import_key),
    FOREIGN KEY (workspace_id, engagement_id) REFERENCES audit_engagements (workspace_id, id),
    FOREIGN KEY (workspace_id, engagement_id, control_id)
        REFERENCES audit_engagement_controls (workspace_id, engagement_id, control_id),
    FOREIGN KEY (workspace_id, engagement_id, population_id)
        REFERENCES audit_engagement_populations (workspace_id, engagement_id, id),
    FOREIGN KEY (workspace_id, population_id, sample_ordinal)
        REFERENCES audit_engagement_population_samples (workspace_id, population_id, ordinal),
    CHECK ((population_id IS NULL) = (sample_ordinal IS NULL))
);

CREATE INDEX audit_engagement_requests_owner
    ON audit_engagement_requests (workspace_id, owner_member_id)
    WHERE state IN ('open', 'in_review', 'returned');

CREATE TABLE audit_engagement_request_messages (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    -- internal: the organization only; shared: the organization and the audit team.
    thread text NOT NULL CHECK (thread IN ('internal', 'shared')),
    body text NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
    author_member_id text NOT NULL CHECK (length(author_member_id) > 0),
    author_role workspace_role NOT NULL CHECK (author_role IN ('operator', 'reviewer')),
    posted_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(posted_at)),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, request_id) REFERENCES audit_engagement_requests (workspace_id, id),
    CHECK (thread = 'shared' OR author_role = 'operator')
);

CREATE INDEX audit_engagement_request_messages_request
    ON audit_engagement_request_messages (workspace_id, request_id, id);

CREATE TABLE audit_engagement_request_answers (
    workspace_id text NOT NULL,
    request_id bigint NOT NULL,
    id bigint GENERATED ALWAYS AS IDENTITY,
    note text NOT NULL CHECK (length(note) BETWEEN 1 AND 4000),
    source_reference text CHECK (length(source_reference) BETWEEN 1 AND 512),
    attachment_document_id bigint,
    attachment_document_version integer,
    prepared_by_member_id text NOT NULL CHECK (length(prepared_by_member_id) > 0),
    prepared_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK (isfinite(prepared_at)),
    discarded_at timestamptz CHECK (isfinite(discarded_at)),
    sent_by_member_id text,
    sent_at timestamptz CHECK (isfinite(sent_at)),
    -- The preparer sent it themselves, saying they are the only operator.
    single_operator boolean NOT NULL DEFAULT false,
    decision text CHECK (decision IN ('accepted', 'returned')),
    decision_reason text CHECK (length(decision_reason) BETWEEN 1 AND 4000),
    decided_by_member_id text,
    decided_at timestamptz CHECK (isfinite(decided_at)),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, request_id) REFERENCES audit_engagement_requests (workspace_id, id),
    FOREIGN KEY (workspace_id, attachment_document_id, attachment_document_version)
        REFERENCES evidence_document_versions (workspace_id, document_id, version),
    CHECK ((attachment_document_id IS NULL) = (attachment_document_version IS NULL)),
    CHECK ((sent_at IS NULL) = (sent_by_member_id IS NULL)),
    CHECK (sent_at IS NULL OR discarded_at IS NULL),
    CHECK (sent_by_member_id IS NULL OR single_operator = (sent_by_member_id = prepared_by_member_id)),
    CHECK ((decision IS NULL) = (decided_at IS NULL) AND (decision IS NULL) = (decided_by_member_id IS NULL)),
    CHECK (decision IS NULL OR sent_at IS NOT NULL),
    CHECK (decision IS DISTINCT FROM 'returned' OR decision_reason IS NOT NULL)
);

-- At most one answer of a request is waiting to be sent or decided.
CREATE UNIQUE INDEX audit_engagement_request_answers_open
    ON audit_engagement_request_answers (workspace_id, request_id)
    WHERE discarded_at IS NULL AND decision IS NULL;

CREATE FUNCTION audit_request_message_append_only() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END
$$;

CREATE TRIGGER audit_engagement_request_messages_append_only
    BEFORE UPDATE OR DELETE ON audit_engagement_request_messages
    FOR EACH ROW EXECUTE FUNCTION audit_request_message_append_only();

-- An answer changes once to be sent or discarded, and once more to be decided.
CREATE FUNCTION audit_request_answer_settled() RETURNS trigger
    LANGUAGE plpgsql AS $$
DECLARE
    old_row jsonb;
    new_row jsonb;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'answer % is kept', OLD.id USING ERRCODE = '55000';
    END IF;
    old_row := to_jsonb(OLD) - 'discarded_at' - 'sent_by_member_id' - 'sent_at' - 'single_operator'
        - 'decision' - 'decision_reason' - 'decided_by_member_id' - 'decided_at';
    new_row := to_jsonb(NEW) - 'discarded_at' - 'sent_by_member_id' - 'sent_at' - 'single_operator'
        - 'decision' - 'decision_reason' - 'decided_by_member_id' - 'decided_at';
    IF old_row IS DISTINCT FROM new_row
       OR OLD.discarded_at IS NOT NULL
       OR OLD.decision IS NOT NULL
       OR (OLD.sent_at IS NOT NULL AND (NEW.sent_at, NEW.sent_by_member_id, NEW.single_operator)
           IS DISTINCT FROM (OLD.sent_at, OLD.sent_by_member_id, OLD.single_operator))
       OR (OLD.sent_at IS NULL AND NEW.decision IS NOT NULL) THEN
        RAISE EXCEPTION 'answer % is settled', OLD.id USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER audit_engagement_request_answers_settled
    BEFORE UPDATE OR DELETE ON audit_engagement_request_answers
    FOR EACH ROW EXECUTE FUNCTION audit_request_answer_settled();

-- A request event names the request in audit_item_id; an import names only the engagement.
ALTER TABLE access_events ADD CONSTRAINT access_events_audit_request_target_check CHECK (
    kind NOT IN ('audit_request_created', 'audit_request_assigned', 'audit_request_message_posted',
                 'audit_request_answer_prepared', 'audit_request_answer_sent', 'audit_request_accepted',
                 'audit_request_returned', 'audit_request_withdrawn', 'audit_request_attachment_read')
    OR (audit_engagement_id IS NOT NULL AND audit_item_id ~ '^[1-9][0-9]*$' AND check_id IS NULL
        AND external_finding_id IS NULL AND applicability_statement_id IS NULL)
);

-- Restate access_events_kind_check with the exact union of
-- 0265_policy_link_restored_activity.sql (355 kinds) plus the 10 request events (365 kinds).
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
    'connector_reconnected', 'connector_settings_saved', 'connector_turned_off',
    'connector_turned_on', 'gdpr_profile_updated', 'policy_control_link_restored',
    'audit_reviewer_invited', 'audit_reviewer_removed',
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
    'audit_population_read', 'audit_population_exported', 'audit_population_sample_drawn',
    'audit_request_created', 'audit_requests_imported', 'audit_request_assigned',
    'audit_request_message_posted', 'audit_request_answer_prepared', 'audit_request_answer_sent',
    'audit_request_accepted', 'audit_request_returned', 'audit_request_withdrawn',
    'audit_request_attachment_read'
));
