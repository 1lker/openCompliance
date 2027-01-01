import { phaseName } from "../audit-engagements/EngagementPlan";
import { formatCount } from "../ui/format";
import { translate } from "../i18n/activity-tokens";
import { testTitle } from "../i18n/testTitles";
import { i18n } from "../i18n";
import { translate as controlText } from "../i18n/controlsFrameworks";
import { isRestrictedExportClass, restrictedExportClassLabel } from "../audit-engagements/helpers";
import {
  evidenceClassLabel,
  formatRetentionDays,
  SYSTEM_RETENTION_ACTOR,
} from "../evidence-retention/types";
import type { components } from "../generated/schema";
import { accessReviewsHref } from "../access-reviews/route";
import type { ControlReviewOutcome } from "../control-reviews/transport";
import { memberRoleLabel } from "../members/transport";
import { peopleHref } from "../people-register/route";
import { assetRecordHref, workspaceHref } from "../routes/paths";
import { isNonNegativeSafeInteger, isPositiveSafeInteger } from "../shared/decoders";
import { stateValueText, type SettingState } from "../test-catalog/settings";
import { TRUST_CENTER_ACTOR, trustCenterActor } from "../trust-center/privacyActor";
import { controlEventLabels, controlReviewed } from "./controlEventLabels";
import {
  isDsrEventKind,
  isInternalAuditEventKind,
  isManagementReviewEventKind,
  isNonconformityEventKind,
  isProcessingEventKind,
  governanceRecordHref,
  newHireLink,
  processingActivityLink,
  recordCommentLink,
  recordCommentNoun,
  recordLinkFor,
  taskLink,
  type ActivityPageLink,
  type ActivityRecordLink,
} from "./recordLinks";
import {
  ACCESS_DEADLINE,
  REFUSED_FILE,
  auditPolicyEventLabels,
  auditStatementRead,
  checkExceptionEventLabels,
  documentEventLabels,
  exampleRoleSwitched,
  policyEventLabelResolvers,
  signatureEventLabels,
  recordCommentEventLabels,
  reportFileDownloaded,
  reviewerEventKinds,
  riskAcceptanceEventLabels,
  riskLifecycleEventLabels,
  riskRevisionEventLabels,
  riskTreatmentItemCancelled,
  scopeFirstDayCorrected,
  statementExported,
  type ActivityEvent,
  type ApiTokenRefusal,
  type ExceptionDecisionDetail,
  type GoogleRosterDecisionRecord,
} from "./transport";
import { areaLabel, HIDEABLE_AREAS } from "../workspace-nav";
import { vendorReadEventLabels } from "./vendorEventLabels";

const syncKinds = new Set([
  "linear_sync", "asana_sync", "linear_conflict", "asana_conflict",
  "slack_conflict", "slack_completed", "slack_acknowledged",
]);

const labels = new Map<string, () => string>([
  ...Array.from(syncKinds, (kind): [string, () => string] => [kind, () => i18n.t(`taskSync.${kind}`)]),
  ...controlEventLabels,
  ...checkExceptionEventLabels,
  ...riskAcceptanceEventLabels,
  ...riskLifecycleEventLabels,
  ...riskRevisionEventLabels,
  ...policyEventLabelResolvers,
  ...signatureEventLabels,
  ...auditPolicyEventLabels,
  ...documentEventLabels,
  ...vendorReadEventLabels,
  ...recordCommentEventLabels,
  ["access_issued", () => translate("events.access_issued")],
  ["malware_refused", () => translate("events.malware_refused")],
  ["finding_template_created", () => translate("events.finding_template_created")],
  ["finding_template_updated", () => translate("events.finding_template_updated")],
  ["finding_template_deleted", () => translate("events.finding_template_deleted")],
  ["notification_email_updated", () => translate("events.notification_email_updated")],
  ["notification_email_removed", () => translate("events.notification_email_removed")],
  ["notification_destination_created", () => translate("events.notification_destination_created")],
  ["notification_destination_updated", () => translate("events.notification_destination_updated")],
  ["notification_destination_removed", () => translate("events.notification_destination_removed")],
  ["notification_destination_secret_rotated", () => translate("events.notification_destination_secret_rotated")],
  ["notification_settings_updated", () => translate("events.notification_settings_updated")],
  ["notification_delivery_retried", () => translate("events.notification_delivery_retried")],
  ["access_revoked", () => translate("events.access_revoked")],
  ["service_request_refused", () => translate("events.service_request_refused")],
  ["service_grant_added", () => translate("events.service_grant_added")],
  ["service_grant_revoked", () => translate("events.service_grant_revoked")],
  ["service_account_reassigned", () => translate("events.service_account_reassigned")],
  ["service_rotation_replayed", () => translate("events.service_rotation_replayed")],
  ["platform_workspace_created", () => translate("events.platform_workspace_created")],
  ["platform_workspace_suspended", () => translate("events.platform_workspace_suspended")],
  ["platform_workspace_resumed", () => translate("events.platform_workspace_resumed")],
  ["platform_workspace_deleted", () => translate("events.platform_workspace_deleted")],
  ["platform_service_account_created", () => translate("events.platform_service_account_created")],
  ["platform_request_refused", () => translate("events.platform_request_refused")],
  ["service_token_rotated", () => translate("events.service_token_rotated")],
  ["service_token_limited", () => translate("events.service_token_limited")],
  ["api_token_created", () => translate("events.api_token_created")],
  ["scim_sync", () => i18n.t("scim:scim_sync")],
  ["scim_contact_changed", () => i18n.t("scim:scim_contact_changed")],
  ["scim_mapping_changed", () => i18n.t("scim:scim_mapping_changed")],
  ["api_token_revoked", () => translate("events.api_token_revoked")],
  ["api_token_webhooks_read", () => translate("events.api_token_webhooks_read")],
  ["api_token_webhooks_changed", () => translate("events.api_token_webhooks_changed")],
  ["api_token_refused", () => translate("events.api_token_refused")],
  ["frame_origins_changed", () => translate("frameOriginsChanged")],
  ["embed_link_issued", () => translate("embedIssued")],
  ["embed_link_refused", () => translate("embedRefused")],
  ["embed_link_redeemed", () => translate("embedRedeemed")],
  ["api_token_record_written", () => translate("recordWritten")],
  ["api_token_records_read", () => i18n.t("automation.events.api_token_records_read")],
  ["api_token_evidence_requested", () => i18n.t("automation.events.api_token_evidence_requested")],
  ["api_token_connector_requested", () => i18n.t("automation.events.api_token_connector_requested")],
  ["api_token_handoff_requested", () => i18n.t("automation.events.api_token_handoff_requested")],
  ["api_token_status_read", () => translate("events.api_token_status_read")],
  ["ai_drafting_settings_read", () => translate("events.ai_drafting_settings_read")],
  ["ai_drafting_settings_saved", () => translate("events.ai_drafting_settings_saved")],
  ["ai_evidence_reading_on", () => translate("events.ai_evidence_reading_on")],
  ["ai_evidence_reading_off", () => translate("events.ai_evidence_reading_off")],
  ["ai_drafting_test_requested", () => translate("events.ai_drafting_test_requested")],
  ["ai_policy_draft_requested", () => translate("events.ai_policy_draft_requested")],
  ["ai_answer_requested", () => translate("events.ai_answer_requested")],
  ["ai_assistant_read", () => translate("events.ai_assistant_read")],
  ["ai_assistant_access_changed", () => translate("events.ai_assistant_access_changed")],
  ["ai_assistant_access_on", () => translate("events.ai_assistant_access_on")],
  ["ai_assistant_access_off", () => translate("events.ai_assistant_access_off")],
  ["ai_assistant_write", () => translate("events.ai_assistant_write")],
  ["ai_assistant_write_refused", () => translate("events.ai_assistant_write_refused")],
  ["api_token_result_pushed", () => translate("events.api_token_result_pushed")],
  ["api_token_change_recorded", () => translate("events.api_token_change_recorded")],
  ["test_setting_changed", () => translate("events.test_setting_changed")],
  ["test_ticket_requested", () => translate("events.test_ticket_requested")],
  ["custom_rule_created", () => translate("events.custom_rule_created")],
  ["custom_rule_revised", () => translate("events.custom_rule_revised")],
  ["custom_rule_retired", () => translate("events.custom_rule_retired")],
  ["custom_list_created", () => translate("events.custom_list_created")],
  ["custom_list_removed", () => translate("events.custom_list_removed")],
  ["custom_list_sent", () => translate("events.custom_list_sent")],
  ["code_check_sent", () => translate("events.code_check_sent")],
  ["aws_account_added", () => translate("events.aws_account_added")],
  ["aws_account_removed", () => translate("events.aws_account_removed")],
  ["aws_schedule_configured", () => translate("events.aws_schedule_configured")],
  ["azure_schedule_configured", () => translate("events.azure_schedule_configured")],
  ["entra_roster_changed", () => translate("events.entra_roster_changed")],
  ["entra_schedule_configured", () => translate("events.entra_schedule_configured")],
  ["member_added", () => translate("events.member_added")],
  ["custom_role_created", () => translate("events.custom_role_created")],
  ["custom_role_deleted", () => translate("events.custom_role_deleted")],
  ["custom_role_assigned", () => translate("events.custom_role_assigned")],
  ["custom_role_removed", () => translate("events.custom_role_removed")],
  ["member_email_changed", () => translate("events.member_email_changed")],
  ["member_role_changed", () => translate("events.member_role_changed")],
  ["member_language_changed", () => i18n.t("account.changed")],
  ["member_name_changed", () => translate("events.member_name_changed")],
  ["member_notifications_changed", () => translate("events.member_notifications_changed")],
  ["workspace_language_changed", () => i18n.t("workspaceLanguage.changed")],
  ["workspace_name_changed", () => translate("events.workspace_name_changed")],
  ["workspace_website_changed", () => translate("events.workspace_website_changed")],
  ["workspace_brand_changed", () => translate("events.workspace_brand_changed")],
  ["workspace_areas_changed", () => translate("events.workspace_areas_changed")],
  ["test_selection_changed", () => translate("events.test_selection_changed")],
  ["workspace_periods_changed", () => translate("events.workspace_periods_changed")],
  ["session_settings_changed", () => translate("events.session_settings_changed")],
  ["password_set", () => translate("events.password_set")],
  ["password_changed", () => translate("events.password_changed")],
  ["password_removed", () => translate("events.password_removed")],
  ["recovery_codes_replaced", () => translate("events.recovery_codes_replaced")],
  ["recovery_code_used", () => translate("events.recovery_code_used")],
  ["passkey_added", () => translate("events.passkey_added")],
  ["passkey_removed", () => translate("events.passkey_removed")],
  ["new_hire_dismissed", () => translate("events.new_hire_dismissed")],
  ["new_hire_step_confirmed", () => translate("events.new_hire_step_confirmed")],
  ["new_hire_step_withdrawn", () => translate("events.new_hire_step_withdrawn")],
  ["people_list_confirmed", () => translate("events.people_list_confirmed")],
  ["people_list_confirmation_withdrawn", () => translate("events.people_list_confirmation_withdrawn")],
  ["device_statements_requested", () => translate("events.device_statements_requested")],
  ["device_statements_stopped", () => translate("events.device_statements_stopped")],
  ["test_not_applicable", () => translate("events.test_not_applicable")],
  ["test_applicable_again", () => translate("events.test_applicable_again")],
  ["people_source_changed", () => translate("events.people_source_changed")],
  ["people_person_corrected", () => translate("events.people_person_corrected")],
  ["framework_activated", () => translate("events.framework_activated")],
  ["framework_deactivated", () => translate("events.framework_deactivated")],
  ["framework_edition_moved", () => translate("events.framework_edition_moved")],
  ["framework_level_chosen", () => translate("events.framework_level_chosen")],
  ["framework_requirement_not_applicable", () => translate("events.framework_requirement_not_applicable")],
  ["framework_requirement_applicable_again", () => translate("events.framework_requirement_applicable_again")],
  ["people_person_added", () => translate("events.people_person_added")],
  ["people_person_left", () => translate("events.people_person_left")],
  ["people_departure_undone", () => translate("events.people_departure_undone")],
  ["people_return_recorded", () => translate("events.people_return_recorded")],
  ["offboarding_removal_days_changed", () => translate("events.offboarding_removal_days_changed")],
  ["people_membership_kept", () => translate("events.people_membership_kept")],
  ["people_manager_changed", () => translate("events.people_manager_changed")],
  ["access_review_started", () => translate("events.access_review_started")],
  ["access_review_signed_off", () => translate("events.access_review_signed_off")],
  ["access_review_signed_off_by_participant", () => translate("events.access_review_signed_off_by_participant")],
  ["access_review_repeat_started", () => translate("events.access_review_repeat_started")],
  ["access_review_repeat_stopped", () => translate("events.access_review_repeat_stopped")],
  ["scope_entry_added", () => translate("events.scope_entry_added")],
  ["scope_entry_revised", () => translate("events.scope_entry_revised")],
  ["scope_entry_retired", () => translate("events.scope_entry_retired")],
  ["scope_entry_reentered", () => translate("events.scope_entry_reentered")],
  ["people_source_decided", () => translate("events.people_source_decided")],
  ["slack_messages_connected", () => translate("events.slack_messages_connected")],
  ["slack_messages_removed", () => translate("events.slack_messages_removed")],
  ["email_settings_saved", () => translate("events.email_settings_saved")],
  ["email_settings_removed", () => translate("events.email_settings_removed")],
  ["password_reset_requested", () => translate("events.password_reset_requested")],
  ["password_reset", () => translate("events.password_reset")],
  ["sign_in_providers_changed", () => translate("events.sign_in_providers_changed")],
  ["workspace_logo_changed", () => translate("events.workspace_logo_changed")],
  ["policy_audience_group_updated", () => translate("events.policy_audience_group_updated")],
  [statementExported, () => translate("events.statementExported")],
  [auditStatementRead, () => translate("events.auditStatementRead")],
  [scopeFirstDayCorrected, () => translate("events.scopeFirstDayCorrected")],
  ["audit_github_window_sample_pinned", () => translate("events.audit_github_window_sample_pinned")],
  ["audit_check_read", () => translate("events.audit_check_read")],
  ["audit_phase_dates_changed", () => translate("events.audit_phase_dates_changed")],
  ["audit_engagement_created", () => translate("events.audit_engagement_created")],
  ["audit_engagement_assurance_set", () => translate("events.audit_engagement_assurance_set")],
  ["audit_engagement_evidence_added", () => translate("events.audit_engagement_evidence_added")],
  ["audit_engagement_read", () => translate("events.audit_engagement_read")],
  ["audit_engagement_revoked", () => translate("events.audit_engagement_revoked")],
  ["audit_reviewer_invited", () => translate("events.audit_reviewer_invited")],
  ["audit_reviewer_removed", () => translate("events.audit_reviewer_removed")],
  ["audit_engagement_released", () => translate("events.audit_engagement_released")],
  ["audit_access_extended", () => translate("events.audit_access_extended")],
  ["audit_engagement_completed", () => translate("events.audit_engagement_completed")],
  ["audit_engagement_reopened", () => translate("events.audit_engagement_reopened")],
  ["audit_feedback_read", () => translate("events.audit_feedback_read")],
  ["audit_feedback_recorded", () => translate("events.audit_feedback_recorded")],
  ["audit_handoff_exported", () => translate("events.audit_handoff_exported")],
  ["handoff_signing_key_created", () => translate("events.handoff_signing_key_created")],
  ["handoff_signing_key_rotated", () => translate("events.handoff_signing_key_rotated")],
  ["audit_manual_evidence_read", () => translate("events.audit_manual_evidence_read")],
  ["audit_report_read", () => translate("events.audit_report_read")],
  ["iso27001_soa_draft_created", () => translate("events.iso27001_soa_draft_created")],
  ["iso27001_soa_draft_updated", () => translate("events.iso27001_soa_draft_updated")],
  ["iso27001_soa_approved", () => translate("events.iso27001_soa_approved")],
  ["iso27001_soa_exported", () => translate("events.iso27001_soa_exported")],
  ["risk_method_updated", () => translate("events.risk_method_updated")],
  ["risk_treatment_item_created", () => translate("events.risk_treatment_item_created")],
  ["risk_treatment_item_updated", () => translate("events.risk_treatment_item_updated")],
  [riskTreatmentItemCancelled, () => translate("events.riskTreatmentItemCancelled")],
  ["risk_snapshot_created", () => translate("events.risk_snapshot_created")],
  ["risk_snapshot_exported", () => translate("events.risk_snapshot_exported")],
  ["isms_objective_recorded", () => translate("events.isms_objective_recorded")],
  ["governance_recorded", () => i18n.t("governance.saved")],
  ["isms_register_recorded", () => translate("events.isms_register_recorded")],
  ["isms_register_suggestion_dismissed", () => translate("events.isms_register_suggestion_dismissed")],
  ["isms_register_suggestion_restored", () => translate("events.isms_register_suggestion_restored")],
  ["soc2_document_saved", () => translate("events.soc2_document_saved")],
  ["soc2_document_approved", () => translate("events.soc2_document_approved")],
  ["soc2_document_exported", () => translate("events.soc2_document_exported")],
  ["soc2_document_signed_copy_added", () => translate("events.soc2_document_signed_copy_added")],
  ["soc2_document_signed_copy_withdrawn", () => translate("events.soc2_document_signed_copy_withdrawn")],
  ["isms_register_approved", () => translate("events.isms_register_approved")],
  ["isms_register_exported", () => translate("events.isms_register_exported")],
  ["hipaa_sra_assessment_created", () => translate("events.hipaa_sra_assessment_created")],
  ["hipaa_sra_version_completed", () => translate("events.hipaa_sra_version_completed")],
  ["hipaa_sra_version_started", () => translate("events.hipaa_sra_version_started")],
  ["hipaa_sra_risk_linked", () => translate("events.hipaa_sra_risk_linked")],
  ["hipaa_sra_exported", () => translate("events.hipaa_sra_exported")],
  ["audit_iso27001_soa_selected", () => translate("events.audit_iso27001_soa_selected")],
  ["audit_iso27001_soa_removed", () => translate("events.audit_iso27001_soa_removed")],
  ["audit_iso27001_soa_read", () => translate("events.audit_iso27001_soa_read")],
  ["program_responsibility_holder_changed", () => translate("events.program_responsibility_holder_changed")],
  ["audit_responsibilities_selected", () => translate("events.audit_responsibilities_selected")],
  ["audit_responsibilities_removed", () => translate("events.audit_responsibilities_removed")],
  ["audit_responsibilities_read", () => translate("events.audit_responsibilities_read")],
  ["audit_risk_snapshot_selected", () => translate("events.audit_risk_snapshot_selected")],
  ["audit_risk_snapshot_removed", () => translate("events.audit_risk_snapshot_removed")],
  ["audit_risk_snapshot_read", () => translate("events.audit_risk_snapshot_read")],
  ["audit_population_generated", () => translate("events.audit_population_generated")],
  ["audit_population_released", () => translate("events.audit_population_released")],
  ["audit_population_read", () => translate("events.audit_population_read")],
  ["audit_population_exported", () => translate("events.audit_population_exported")],
  ["audit_population_sample_drawn", () => translate("events.audit_population_sample_drawn")],
  ["audit_request_created", () => translate("events.audit_request_created")],
  ["audit_requests_imported", () => translate("events.audit_requests_imported")],
  ["audit_request_assigned", () => translate("events.audit_request_assigned")],
  ["audit_request_message_posted", () => translate("events.audit_request_message_posted")],
  ["audit_request_answer_prepared", () => translate("events.audit_request_answer_prepared")],
  ["audit_request_answer_sent", () => translate("events.audit_request_answer_sent")],
  ["audit_request_accepted", () => translate("events.audit_request_accepted")],
  ["audit_request_returned", () => translate("events.audit_request_returned")],
  ["audit_request_withdrawn", () => translate("events.audit_request_withdrawn")],
  ["audit_request_attachment_read", () => translate("events.audit_request_attachment_read")],
  ["evidence_exported", () => translate("events.evidence_exported")],
  ["evidence_read", () => translate("events.evidence_read")],
  ["external_finding_created", () => translate("events.external_finding_created")],
  ["external_finding_updated", () => translate("events.external_finding_updated")],
  ["external_finding_read", () => translate("events.external_finding_read")],
  ["external_report_recorded", () => translate("events.external_report_recorded")],
  [reportFileDownloaded, () => translate("events.reportFileDownloaded")],
  ["check_draft_generated", () => translate("events.check_draft_generated")],
  ["check_draft_edited", () => translate("events.check_draft_edited")],
  ["check_draft_approved", () => translate("events.check_draft_approved")],
  ["check_draft_dismissed", () => translate("events.check_draft_dismissed")],
  ["connector_scope_changed", () => translate("events.connector_scope_changed")],
  ["connector_secret_rotated", () => translate("events.connector_secret_rotated")],
  ["connector_disconnected", () => translate("events.connector_disconnected")],
  ["connector_reconnected", () => translate("events.connector_reconnected")],
  ["email_domain_added", () => translate("events.email_domain_added")],
  ["email_domain_updated", () => translate("events.email_domain_updated")],
  ["email_domain_removed", () => translate("events.email_domain_removed")],
  ["email_domain_schedule_changed", () => translate("events.email_domain_schedule_changed")],
  ["website_added", () => translate("events.website_added")],
  ["website_removed", () => translate("events.website_removed")],
  ["website_schedule_changed", () => translate("events.website_schedule_changed")],
  ["github_evidence_captured", () => translate("events.github_evidence_captured")],
  ["github_remediation_assigned", () => translate("events.github_remediation_assigned")],
  ["github_remediation_verified", () => translate("events.github_remediation_verified")],
  ["github_remediation_migrated", () => translate("events.github_remediation_migrated")],
  ["github_repository_out_of_scope", () => translate("events.github_repository_out_of_scope")],
  ["github_repository_selected", () => translate("events.github_repository_selected")],
  ["github_schedule_configured", () => translate("events.github_schedule_configured")],
  ["github_window_collected", () => translate("events.github_window_collected")],
  ["google_cloud_exclusion_added", () => translate("events.google_cloud_exclusion_added")],
  ["google_cloud_exclusion_removed", () => translate("events.google_cloud_exclusion_removed")],
  ["google_cloud_schedule_configured", () => translate("events.google_cloud_schedule_configured")],
  ["google_roster_changed", () => translate("events.google_roster_changed")],
  ["google_schedule_configured", () => translate("events.google_schedule_configured")],
  ["google_workspace_collected", () => translate("events.google_workspace_collected")],
  ["google_workspace_consented", () => translate("events.google_workspace_consented")],
  ["google_workspace_disconnected", () => translate("events.google_workspace_disconnected")],
  ["jumpcloud_collected", () => translate("events.jumpcloud_collected")],
  ["jumpcloud_connected", () => translate("events.jumpcloud_connected")],
  ["jumpcloud_disconnected", () => translate("events.jumpcloud_disconnected")],
  ["jumpcloud_schedule_configured", () => translate("events.jumpcloud_schedule_configured")],
  ["intune_collected", () => translate("events.intune_collected")],
  ["intune_schedule_configured", () => translate("events.intune_schedule_configured")],
  ["jamf_pro_collected", () => translate("events.jamf_pro_collected")],
  ["jamf_pro_schedule_configured", () => translate("events.jamf_pro_schedule_configured")],
  ["kandji_collected", () => translate("events.kandji_collected")],
  ["kandji_schedule_configured", () => translate("events.kandji_schedule_configured")],
  ["crowdstrike_falcon_collected", () => translate("events.crowdstrike_falcon_collected")],
  ["crowdstrike_falcon_schedule_configured", () => translate("events.crowdstrike_falcon_schedule_configured")],
  ["microsoft_defender_endpoint_collected", () => translate("events.microsoft_defender_endpoint_collected")],
  ["microsoft_defender_endpoint_schedule_configured", () => translate("events.microsoft_defender_endpoint_schedule_configured")],
  ["datadog_collected", () => translate("events.datadog_collected")],
  ["datadog_schedule_configured", () => translate("events.datadog_schedule_configured")],
  ["knowbe4_collected", () => translate("events.knowbe4_collected")],
  ["knowbe4_schedule_configured", () => translate("events.knowbe4_schedule_configured")],
  ["onepassword_collected", () => translate("events.onepassword_collected")],
  ["onepassword_schedule_configured", () => translate("events.onepassword_schedule_configured")],
  ["pagerduty_collected", () => translate("events.pagerduty_collected")],
  ["pagerduty_schedule_configured", () => translate("events.pagerduty_schedule_configured")],
  ["jira_collected", () => translate("events.jira_collected")],
  ["jira_schedule_configured", () => translate("events.jira_schedule_configured")],
  ["linear_collected", () => translate("events.linear_collected")],
  ["linear_schedule_configured", () => translate("events.linear_schedule_configured")],
  ["snyk_collected", () => translate("events.snyk_collected")],
  ["snyk_schedule_configured", () => translate("events.snyk_schedule_configured")],
  ["sophos_central_collected", () => translate("events.sophos_central_collected")],
  ["sophos_central_schedule_configured", () => translate("events.sophos_central_schedule_configured")],
  ["fleet_collected", () => translate("events.fleet_collected")],
  ["oci_collected", () => translate("events.oci_collected")],
  ["anthropic_collected", () => translate("events.anthropic_collected")],
  ["openai_collected", () => translate("events.openai_collected")],
  ["clerk_collected", () => translate("events.clerk_collected")],
  ["doppler_collected", () => translate("events.doppler_collected")],
  ["hetzner_collected", () => translate("events.hetzner_collected")],
  ["terraform_collected", () => translate("events.terraform_collected")],
  ["kubernetes_collected", () => translate("events.kubernetes_collected")],
  ["sentry_collected", () => translate("events.sentry_collected")],
  ["posthog_collected", () => translate("events.posthog_collected")],
  ["notion_collected", () => translate("events.notion_collected")],
  ["confluence_collected", () => translate("events.confluence_collected")],
  ["zendesk_collected", () => translate("events.zendesk_collected")],
  ["fleet_schedule_configured", () => translate("events.fleet_schedule_configured")],
  ["personio_collected", () => translate("events.personio_collected")],
  ["personio_schedule_configured", () => translate("events.personio_schedule_configured")],
  ["hibob_collected", () => translate("events.hibob_collected")],
  ["hibob_schedule_configured", () => translate("events.hibob_schedule_configured")],
  ["auth0_collected", () => translate("events.auth0_collected")],
  ["auth0_schedule_configured", () => translate("events.auth0_schedule_configured")],
  ["tailscale_collected", () => translate("events.tailscale_collected")],
  ["tailscale_schedule_configured", () => translate("events.tailscale_schedule_configured")],
  ["sentinelone_collected", () => translate("events.sentinelone_collected")],
  ["sentinelone_schedule_configured", () => translate("events.sentinelone_schedule_configured")],
  ["oci_schedule_configured", () => translate("events.oci_schedule_configured")],
  ["anthropic_schedule_configured", () => translate("events.anthropic_schedule_configured")],
  ["openai_schedule_configured", () => translate("events.openai_schedule_configured")],
  ["clerk_schedule_configured", () => translate("events.clerk_schedule_configured")],
  ["doppler_schedule_configured", () => translate("events.doppler_schedule_configured")],
  ["hetzner_schedule_configured", () => translate("events.hetzner_schedule_configured")],
  ["terraform_schedule_configured", () => translate("events.terraform_schedule_configured")],
  ["kubernetes_schedule_configured", () => translate("events.kubernetes_schedule_configured")],
  ["sentry_schedule_configured", () => translate("events.sentry_schedule_configured")],
  ["posthog_schedule_configured", () => translate("events.posthog_schedule_configured")],
  ["notion_schedule_configured", () => translate("events.notion_schedule_configured")],
  ["confluence_schedule_configured", () => translate("events.confluence_schedule_configured")],
  ["zendesk_schedule_configured", () => translate("events.zendesk_schedule_configured")],
  ["asset_recorded", () => translate("events.asset_recorded")],
  ["asset_updated", () => translate("events.asset_updated")],
  ["asset_retired", () => translate("events.asset_retired")],
  ["asset_left_out_of_tests", () => translate("events.asset_left_out_of_tests")],
  ["asset_tested_again", () => translate("events.asset_tested_again")],
  ["ad_hoc_task_recorded", () => translate("events.ad_hoc_task_recorded")],
  ["ad_hoc_task_created", () => translate("events.ad_hoc_task_created")],
  ["ad_hoc_task_updated", () => translate("events.ad_hoc_task_updated")],
  ["ad_hoc_task_completed", () => translate("events.ad_hoc_task_completed")],
  ["work_marked_not_relevant", () => translate("events.work_marked_not_relevant")],
  ["snowflake_collected", () => translate("events.snowflake_collected")],
  ["snowflake_schedule_configured", () => translate("events.snowflake_schedule_configured")],
  ["tenable_vm_collected", () => translate("events.tenable_vm_collected")],
  ["tenable_vm_schedule_configured", () => translate("events.tenable_vm_schedule_configured")],
  ["qualys_vmdr_collected", () => translate("events.qualys_vmdr_collected")],
  ["qualys_vmdr_schedule_configured", () => translate("events.qualys_vmdr_schedule_configured")],
  ["oidc_identity_linked", () => translate("events.oidc_identity_linked")],
  ["oidc_policy_invalidated", () => translate("events.oidc_policy_invalidated")],
  ["sign_in_throttled", () => translate("events.sign_in_throttled")],
  ["okta_collected", () => translate("events.okta_collected")],
  ["okta_roster_changed", () => translate("events.okta_roster_changed")],
  ["okta_schedule_configured", () => translate("events.okta_schedule_configured")],
  ["framework_draft_saved", () => translate("events.framework_draft_saved")],
  ["framework_draft_discarded", () => translate("events.framework_draft_discarded")],
  ["framework_edition_published", () => translate("events.framework_edition_published")],
  ["prowler_framework_suggestion_decided", () => translate("events.prowler_framework_suggestion_decided")],
  ["prowler_import_settings_updated", () => translate("events.prowler_import_settings_updated")],
  ["prowler_scan_imported", () => translate("events.prowler_scan_imported")],
  ["prowler_scan_source_downloaded", () => translate("events.prowler_scan_source_downloaded")],
  ["rippling_collected", () => translate("events.rippling_collected")],
  ["rippling_schedule_configured", () => translate("events.rippling_schedule_configured")],
  ["bamboohr_collected", () => translate("events.bamboohr_collected")],
  ["bamboohr_schedule_configured", () => translate("events.bamboohr_schedule_configured")],
  ["deel_collected", () => translate("events.deel_collected")],
  ["deel_schedule_configured", () => translate("events.deel_schedule_configured")],
  ["people_joins_screening_imported", () => translate("events.people_joins_screening_imported")],
  ["people_joins_training_imported", () => translate("events.people_joins_training_imported")],
  ["people_joins_collected", () => translate("events.people_joins_collected")],
  ["supabase_collected", () => translate("events.supabase_collected")],
  ["supabase_schedule_configured", () => translate("events.supabase_schedule_configured")],
  ["vercel_collected", () => translate("events.vercel_collected")],
  ["vercel_schedule_configured", () => translate("events.vercel_schedule_configured")],
  ["cloudflare_collected", () => translate("events.cloudflare_collected")],
  ["cloudflare_schedule_configured", () => translate("events.cloudflare_schedule_configured")],
  ["netlify_collected", () => translate("events.netlify_collected")],
  ["netlify_schedule_configured", () => translate("events.netlify_schedule_configured")],
  ["heroku_connected", () => translate("events.heroku_connected")],
  ["heroku_disconnected", () => translate("events.heroku_disconnected")],
  ["heroku_collected", () => translate("events.heroku_collected")],
  ["heroku_schedule_configured", () => translate("events.heroku_schedule_configured")],
  ["render_connected", () => translate("events.render_connected")],
  ["render_disconnected", () => translate("events.render_disconnected")],
  ["render_collected", () => translate("events.render_collected")],
  ["render_schedule_configured", () => translate("events.render_schedule_configured")],
  ["digitalocean_connected", () => translate("events.digitalocean_connected")],
  ["digitalocean_disconnected", () => translate("events.digitalocean_disconnected")],
  ["digitalocean_collected", () => translate("events.digitalocean_collected")],
  ["digitalocean_schedule_configured", () => translate("events.digitalocean_schedule_configured")],
  ["mongodb_atlas_connected", () => translate("events.mongodb_atlas_connected")],
  ["mongodb_atlas_disconnected", () => translate("events.mongodb_atlas_disconnected")],
  ["mongodb_atlas_collected", () => translate("events.mongodb_atlas_collected")],
  ["mongodb_atlas_schedule_configured", () => translate("events.mongodb_atlas_schedule_configured")],
  ["azure_devops_connected", () => translate("events.azure_devops_connected")],
  ["azure_devops_disconnected", () => translate("events.azure_devops_disconnected")],
  ["azure_devops_collected", () => translate("events.azure_devops_collected")],
  ["azure_devops_schedule_configured", () => translate("events.azure_devops_schedule_configured")],
  ["azure_devops_repository_decided", () => translate("events.azure_devops_repository_decided")],
  ["azure_devops_retrospective_approved", () => translate("events.azure_devops_retrospective_approved")],
  ["bitbucket_connected", () => translate("events.bitbucket_connected")],
  ["bitbucket_disconnected", () => translate("events.bitbucket_disconnected")],
  ["bitbucket_collected", () => translate("events.bitbucket_collected")],
  ["bitbucket_schedule_configured", () => translate("events.bitbucket_schedule_configured")],
  ["bitbucket_repository_decided", () => translate("events.bitbucket_repository_decided")],
  ["bitbucket_retrospective_approved", () => translate("events.bitbucket_retrospective_approved")],
  ["bitbucket_manual_evidence_recorded", () => translate("events.bitbucket_manual_evidence_recorded")],
  ["gitlab_connected", () => translate("events.gitlab_connected")],
  ["gitlab_disconnected", () => translate("events.gitlab_disconnected")],
  ["gitlab_collected", () => translate("events.gitlab_collected")],
  ["gitlab_schedule_configured", () => translate("events.gitlab_schedule_configured")],
  ["gitlab_project_decided", () => translate("events.gitlab_project_decided")],
  ["github_retrospective_approved", () => translate("events.github_retrospective_approved")],
  ["gitlab_retrospective_approved", () => translate("events.gitlab_retrospective_approved")],
  ["review_disposition_recorded", () => translate("events.review_disposition_recorded")],
  ["review_follow_up_opened", () => translate("events.review_follow_up_opened")],
  ["review_follow_up_responded", () => translate("events.review_follow_up_responded")],
  ["review_follow_up_resolved", () => translate("events.review_follow_up_resolved")],
  ["review_read", () => translate("events.review_read")],
  ["retention_rule_updated", () => translate("events.retention_rule_updated")],
  ["retention_run_completed", () => translate("events.retention_run_completed")],
  ["legal_hold_placed", () => translate("events.legal_hold_placed")],
  ["legal_hold_released", () => translate("events.legal_hold_released")],
  ["evidence_redacted", () => translate("events.evidence_redacted")],
  ["audit_export_restriction_updated", () => translate("events.audit_export_restriction_updated")],
  ["audit_record_withdrawn", () => translate("events.audit_record_withdrawn")],
  ["audit_record_access_denied", () => translate("events.audit_record_access_denied")],
  ["dsr_erasure_executed", () => translate("events.dsr_erasure_executed")],
  ["break_glass_sign_in", () => i18n.t("saml.recoveryEvent")],
  ["saml_settings_changed", () => i18n.t("saml.settingsEvent")],
  ["signed_in", () => translate("events.signed_in")],
  ["signed_out", () => translate("events.signed_out")],
  [exampleRoleSwitched, () => translate("events.exampleRoleSwitched")],
  ["remediation_closed_without_proof", () => translate("events.remediation_closed_without_proof")],
  ["installation_identity_confirmed", () => translate("events.installation_identity_confirmed")],
  ["restore_drill_recorded", () => translate("events.restore_drill_recorded")],
  ["trust_center_document_published", () => translate("events.trust_center_document_published")],
  ["trust_center_document_updated", () => translate("events.trust_center_document_updated")],
  ["trust_center_document_withdrawn", () => translate("events.trust_center_document_withdrawn")],
  ["trust_center_update_published", () => i18n.t("trust-updates:activityPublished")],
  ["trust_center_settings_updated", () => translate("events.trust_center_settings_updated")],
  ["trust_center_access_approved", () => translate("events.trust_center_access_approved")],
  ["trust_center_access_declined", () => translate("events.trust_center_access_declined")],
  ["trust_center_access_revoked", () => translate("events.trust_center_access_revoked")],
  ["trust_center_access_link_reissued", () => translate("events.trust_center_access_link_reissued")],
  ["trust_center_requester_erased", () => translate("events.trust_center_requester_erased")],
  ["connector_settings_saved", () => translate("events.connector_settings_saved")],
  ["connector_turned_off", () => translate("events.connector_turned_off")],
  ["connector_turned_on", () => translate("events.connector_turned_on")],
  ["gdpr_profile_updated", () => translate("events.gdpr_profile_updated")],
  ["program_profile_updated", () => translate("events.program_profile_updated")],
  ["dsr_created", () => translate("events.dsr_created")],
  ["dsr_updated", () => translate("events.dsr_updated")],
  ["dsr_identity_updated", () => translate("events.dsr_identity_updated")],
  ["dsr_clock_paused", () => translate("events.dsr_clock_paused")],
  ["dsr_clock_resumed", () => translate("events.dsr_clock_resumed")],
  ["dsr_deadline_extended", () => translate("events.dsr_deadline_extended")],
  ["dsr_closed", () => translate("events.dsr_closed")],
  ["dsr_anonymised", () => translate("events.dsr_anonymised")],
  ["dsr_retention_run", () => translate("events.dsr_retention_run")],
  ["dsr_exported", () => translate("events.dsr_exported")],
  ["dsr_settings_updated", () => translate("events.dsr_settings_updated")],
  ["audit_dsr_read", () => translate("events.audit_dsr_read")],
  ["incident_created", () => translate("events.incident_created")],
  ["incident_updated", () => translate("events.incident_updated")],
  ["incident_state_changed", () => translate("events.incident_state_changed")],
  ["incident_breach_updated", () => translate("events.incident_breach_updated")],
  ["incident_timeline_recorded", () => translate("events.incident_timeline_recorded")],
  ["incident_closed", () => translate("events.incident_closed")],
  ["incident_engagement_pinned", () => translate("events.incident_engagement_pinned")],
  ["incident_engagement_unpinned", () => translate("events.incident_engagement_unpinned")],
  ["audit_incident_read", () => translate("events.audit_incident_read")],
  ["change_record_created", () => translate("events.change_record_created")],
  ["change_record_submitted", () => translate("events.change_record_submitted")],
  ["change_record_returned_to_draft", () => translate("events.change_record_returned_to_draft")],
  ["change_record_approved", () => translate("events.change_record_approved")],
  ["change_record_rejected", () => translate("events.change_record_rejected")],
  ["change_record_implemented", () => translate("events.change_record_implemented")],
  ["change_record_closed", () => translate("events.change_record_closed")],
  ["change_record_not_carried_out", () => translate("events.change_record_not_carried_out")],
  ["change_record_imported", () => translate("events.change_record_imported")],
  ["change_record_settings_updated", () => translate("events.change_record_settings_updated")],
  ["processing_activity_created", () => translate("events.processing_activity_created")],
  ["processing_activity_revised", () => translate("events.processing_activity_revised")],
  ["processing_activity_reviewed", () => translate("events.processing_activity_reviewed")],
  ["processing_dpia_screened", () => translate("events.processing_dpia_screened")],
  ["processing_dpia_recorded", () => translate("events.processing_dpia_recorded")],
  ["processing_register_exported", () => translate("events.processing_register_exported")],
  ["audit_privacy_assessment_selected", () => translate("events.audit_privacy_assessment_selected")],
  ["audit_privacy_assessment_withdrawn", () => translate("events.audit_privacy_assessment_withdrawn")],
  ["audit_processing_export_selected", () => translate("events.audit_processing_export_selected")],
  ["audit_processing_export_removed", () => translate("events.audit_processing_export_removed")],
  ["audit_processing_export_read", () => translate("events.audit_processing_export_read")],
  ["vulnerability_created", () => translate("events.vulnerability_created")],
  ["vulnerability_updated", () => translate("events.vulnerability_updated")],
  ["vulnerability_fixed", () => translate("events.vulnerability_fixed")],
  ["vulnerability_reopened", () => translate("events.vulnerability_reopened")],
  ["vulnerability_acceptance_proposed", () => translate("events.vulnerability_acceptance_proposed")],
  ["vulnerability_acceptance_approved", () => translate("events.vulnerability_acceptance_approved")],
  ["vulnerability_acceptance_rejected", () => translate("events.vulnerability_acceptance_rejected")],
  ["vulnerability_false_positive_proposed", () => translate("events.vulnerability_false_positive_proposed")],
  ["vulnerability_false_positive_confirmed", () => translate("events.vulnerability_false_positive_confirmed")],
  ["vulnerability_false_positive_rejected", () => translate("events.vulnerability_false_positive_rejected")],
  ["vulnerability_policy_updated", () => translate("events.vulnerability_policy_updated")],
  ["vulnerability_feed_turned_on", () => translate("events.vulnerability_feed_turned_on")],
  ["vulnerability_feed_turned_off", () => translate("events.vulnerability_feed_turned_off")],
  ["vulnerability_imported", () => translate("events.vulnerability_imported")],
  ["vulnerability_reviewer_selected", () => translate("events.vulnerability_reviewer_selected")],
  ["vulnerability_reviewer_unselected", () => translate("events.vulnerability_reviewer_unselected")],
  ["governance_cadence_updated", () => translate("events.governance_cadence_updated")],
  ["internal_audit_created", () => translate("events.internal_audit_created")],
  ["internal_audit_revised", () => translate("events.internal_audit_revised")],
  ["internal_audit_finding_recorded", () => translate("events.internal_audit_finding_recorded")],
  ["audit_internal_audit_read", () => translate("events.audit_internal_audit_read")],
  ["management_review_created", () => translate("events.management_review_created")],
  ["management_review_revised", () => translate("events.management_review_revised")],
  ["management_review_completed", () => translate("events.management_review_completed")],
  ["audit_management_review_read", () => translate("events.audit_management_review_read")],
  ["nonconformity_created", () => translate("events.nonconformity_created")],
  ["nonconformity_revised", () => translate("events.nonconformity_revised")],
  ["nonconformity_effectiveness_reviewed", () => translate("events.nonconformity_effectiveness_reviewed")],
  ["audit_nonconformity_read", () => translate("events.audit_nonconformity_read")],
]);

/** Every known `access_events.kind` value supported by the Activity screen and filter bar. */
export const ALL_ACTIVITY_EVENT_KINDS: ReadonlySet<string> = new Set(labels.keys());

/**
 * Read/"viewed" event kinds hidden by default (`reads=exclude`) and matched by `reads=include`/`only`.
 * Kept in parity with `apps/api/crates/views/src/workspace_activity/labels.rs::VIEWED_EVENT_KINDS`.
 */
export const VIEWED_EVENT_KIND_SET: ReadonlySet<string> = new Set([
  "api_token_webhooks_read",
  "api_token_records_read",
  "api_token_status_read",
  "ai_drafting_settings_read",
  "ai_assistant_read",
  "evidence_read",
  "document_viewed",
  "review_read",
  "external_finding_read",
  "audit_engagement_read",
  "audit_check_read",
  "audit_report_read",
  "audit_feedback_read",
  "audit_manual_evidence_read",
  "audit_applicability_statement_read",
  "policy_signature_viewed",
  "audit_policy_read",
  "audit_policy_roster_read",
  "audit_vendor_read",
  "audit_vendor_revisions_read",
  "audit_vendor_comments_read",
  "audit_dsr_read",
  "audit_incident_read",
  "audit_processing_export_read",
  "audit_internal_audit_read",
  "audit_management_review_read",
  "audit_nonconformity_read",
  "audit_iso27001_soa_read",
  "audit_risk_snapshot_read",
  "audit_responsibilities_read",
  "audit_population_read",
  "audit_request_attachment_read",
]);

/** Resolve translated event names before sorting the filter choices. */
export function activityEventTypeOptions(locale: string) {
  return [...labels.keys()]
    .map((value) => ({ value, label: eventKindLabel(value) }))
    .sort((a, b) => a.label.localeCompare(b.label, locale));
}

const targets = [
  ["check", "checkId", true],
  ["externalFinding", "externalFindingId", true],
  ["auditEngagement", "auditEngagementId", true],
  ["auditItem", "auditItemId", false],
  ["control", "controlId", true],
  ["revision", "controlRevision", false],
  ["statement", "applicabilityStatementId", true],
  ["scopeEntry", "scopeEntryId", true],
  ["policy", "policyId", true],
  ["revision", "policyRevision", false],
  ["document", "documentId", true],
  ["version", "documentVersion", false],
  ["reportFile", "reportFileId", false],
  ["incident", "incidentId", true],
  ["changeRecord", "changeRecordId", true],
  ["vulnerability", "vulnerabilityId", true],
  ["customRule", "customRuleId", true],
] as const;

/** Revision and version numbers are read as numbers, not copied as identifiers. */
export const numberedTargets: ReadonlySet<string> = new Set(["controlRevision", "policyRevision", "documentVersion"]);

/** Engagement changes whose item is the recorded change; audit team events (`reviewerEventKinds`) name the reviewer, and vendor reads the vendor. */
const changeRecordEvents: ReadonlySet<string> = new Set([
  "audit_access_extended",
  "audit_engagement_reopened",
  "audit_engagement_assurance_set",
]);

export const rosterDecisionKind = "google_roster_changed";
export const oktaRosterDecisionKind = "okta_roster_changed";
export const entraRosterDecisionKind = "entra_roster_changed";

const rosterDecisionLabels: Record<GoogleRosterDecisionRecord, string> = {
  get added() { return translate("addedToTheRoster"); },
  get removed() { return translate("removedFromTheRoster"); },
  get excluded() { return translate("excludedFromPopulation"); },
  get returned() { return translate("returnedToTheRoster"); },
};

const apiTokenRefusalLabels: Record<ApiTokenRefusal, string> = {
  get expired() { return translate("theTokenHadExpired"); },
  get revoked() { return translate("tokenRevoked"); },
  get out_of_scope() { return translate("outOfScope"); },
};

/** The ID of a pinned check revision: the check is named, and the revision fingerprint is not shown in the body. */
const REVISION_FINGERPRINT = /^sha256:[0-9a-f]{64}$/;

export function actionLabel(event: ActivityEvent): string {
  if (event.unreadableKind !== null) {
    return translate("detailsUnreadable", { label: eventKindLabel(event.unreadableKind) });
  }
  if (event.typedName) return translate("events.policyByLink");
  if (event.auditPhaseChange) {
    const { kind, assuranceType } = event.auditPhaseChange;
    return translate("phaseDatesChanged", { phase: phaseName(kind, assuranceType) });
  }
  if (event.kind === exampleRoleSwitched && event.previousMemberId === null) {
    return translate("signedIn");
  }
  if (event.kind === "api_token_record_written" && event.syncRecord) {
    const [kind, id] = event.syncRecord.split(" ");
    if (id && (kind === "framework" || kind === "task" || kind === "control" || kind === "risk" || kind === "policy" || kind === "vendor")) {
      const type = kind === "task" ? i18n.t("taskSync.task") : translate(kind);
      return translate("syncRecord", { label: eventKindLabel(event.kind), type, id });
    }
  }
  if (syncKinds.has(event.kind)) {
    const [type = "", id] = (event.syncRecord ?? "").split(" ");
    const label = eventKindLabel(event.kind);
    if (!["task", "action", "policy", "identity"].includes(type)) return label;
    return translate(id ? "syncRecord" : "syncType", { label, type: i18n.t(`taskSync.${type}`), id });
  }
  return eventKindLabel(event.kind);
}

export function eventKindLabel(kind: string): string {
  // This event exists only in multi mode. Keep it out of the shared filter choices.
  if (kind === "workspace_export_queued") return translate("events.workspace_export_queued");
  if (kind === "cookie_banner_published") return i18n.t("cookies.publicationEvent");
  const label = labels.get(kind);
  return label?.() ?? translate("recordedActivity");
}

/** "Access control policy, revision 3" */
export function withNumber(title: string, word: string, number: number | null): string {
  return number === null ? title : translate("numberedTitle", { title, word, number: formatCount(number) });
}

/** The person an event names: by name when the server sent one, else its member ID, which `people` reads as "Unknown member". */
export function eventPerson(person: ActivityEvent["member"], memberId: string) {
  return person ?? memberId;
}

export { SYSTEM_RETENTION_ACTOR };

/** Human-readable label for built-in non-member system actor IDs. */
export function systemActorLabel(id: string): string | null {
  if (id === "system") return translate("system");
  if (id === SYSTEM_RETENTION_ACTOR) return i18n.t("workspace-admin:retention.scheduler");
  if (id === TRUST_CENTER_ACTOR) return trustCenterActor().displayName;
  return null;
}

/** What a command on the server does to a member's access. */
const SERVER_ACCESS_KINDS: ReadonlySet<string> = new Set(["access_issued", "access_revoked"]);

/**
 * True when a command on the server (`issue-access`, `sign-in-code`, `revoke-access`) gave or ended a member's access.
 * No member did it, so the event has no actor; the member it names is the one it was done to, not the one who acted.
 */
export function isServerAccessCommand(event: ActivityEvent): boolean {
  return SERVER_ACCESS_KINDS.has(event.kind) && event.actorMemberId === null;
}

/** True when the event's member is whom it was done to, beside the actor. */
export function namesAffectedMember(event: ActivityEvent): boolean {
  return event.actorMemberId !== null || isServerAccessCommand(event);
}

/** Whom the event was done to, for a list row that already names who did it: a member who acted on themselves is not named twice. */
export function affectedPerson(event: ActivityEvent) {
  if (reviewerEventKinds.has(event.kind) && event.auditItemId !== null) return eventPerson(event.reviewer, event.auditItemId);
  if (!namesAffectedMember(event) || event.memberId === event.actorMemberId) return undefined;
  return eventPerson(event.member, event.memberId);
}

/** Who performed the event: the operator who changed a membership, otherwise the recorded member. */
export function eventActor(event: ActivityEvent) {
  if (event.typedName) return { id: event.memberId, displayName: event.typedName };
  if (event.actorMemberId !== null) {
    if (event.actorMemberId === SYSTEM_RETENTION_ACTOR) {
      return { id: SYSTEM_RETENTION_ACTOR, displayName: i18n.t("workspace-admin:retention.scheduler") };
    }
    return eventPerson(event.actor, event.actorMemberId);
  }
  if (isServerAccessCommand(event)) return "system";
  if (event.memberId === TRUST_CENTER_ACTOR) return trustCenterActor();
  if (event.memberId === SYSTEM_RETENTION_ACTOR) {
    return { id: SYSTEM_RETENTION_ACTOR, displayName: i18n.t("workspace-admin:retention.scheduler") };
  }
  return eventPerson(event.member, event.memberId);
}

/** True when an event actor is the system account rather than an individual member. */
export function isSystemActor(actor: ReturnType<typeof eventActor>): boolean {
  if (typeof actor === "string") return actor === "system";
  return actor.id === "system" && actor.displayName.trim() === "";
}

/** A test setting's state as a change names it: the value, marked when it is the published default. */
export function settingStateText(state: SettingState): string {
  return state.state === "default" ? translate("defaultValue", { value: stateValueText(state) }) : stateValueText(state);
}

/** The rule that let the member decide a check exception. */
export function exceptionDecisionRule({ decidedAs, singleOperator }: ExceptionDecisionDetail): string {
  if (singleOperator) return i18n.t("policies-risks-checks:exceptions.noIndependentApprover");
  return decidedAs === "reviewer" ? translate("externalReviewer") : translate("independentApprover");
}

/** The rule an approver's decision on a risk acceptance was made under. */
export function riskDecisionRule(kind: string, singleOperator: boolean): string {
  return kind === "risk_acceptance_approved" && singleOperator ? i18n.t("policies-risks-checks:exceptions.noIndependentApprover") : translate("independentApprover");
}

/** Formats a throttling window in plain words (`900` → `"15 minutes"`). */
export function formatThrottleWindow(seconds: number): string {
  if (seconds >= 3600 && seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return translate("hours", { count: hours, total: formatCount(hours) });
  }
  if (seconds >= 60 && seconds % 60 === 0) {
    const minutes = seconds / 60;
    return translate("minutes", { count: minutes, total: formatCount(minutes) });
  }
  return translate("seconds", { count: seconds, total: formatCount(seconds) });
}

/** One-line summary for `sign_in_throttled` naming attempts, window, and source (never an access code). */
export function signInThrottleSummary(event: ActivityEvent): string | null {
  if (event.kind !== "sign_in_throttled") return null;
  if (!event.signInThrottle) return translate("attemptsThrottled");
  const { scope, attempts, windowSeconds, source } = event.signInThrottle;
  const attemptText = translate("attempts", { count: attempts, total: formatCount(attempts) });
  const windowText = formatThrottleWindow(windowSeconds);
  if (source) {
    return scope === "member"
      ? translate("throttleMemberSource", { attemptText, windowText, source })
      : translate("throttleSource", { attemptText, windowText, source });
  }
  return scope === "member"
    ? translate("throttleMember", { attemptText, windowText })
    : translate("throttleSingle", { attemptText, windowText });
}

/** One-line summary for `oidc_policy_invalidated`. */
export function oidcPolicySummary(event: ActivityEvent): string | null {
  if (event.kind !== "oidc_policy_invalidated") return null;
  return translate("sessionsEnded");
}

/** A holder change in words: the responsibility, who holds it now and who held it before. */
export function responsibilitySummary(event: ActivityEvent): string | null {
  const change = event.responsibility;
  if (!change) return null;
  const name = (person: { displayName: string }) => person.displayName.trim() || translate("unnamed");
  if (change.holder && change.previousHolder) {
    return translate("responsibilityTookOver", { responsibility: change.name, name: name(change.holder), previous: name(change.previousHolder) });
  }
  if (change.holder) return translate("responsibilityNamed", { responsibility: change.name, name: name(change.holder) });
  return change.previousHolder
    ? translate("responsibilityLeft", { responsibility: change.name, name: name(change.previousHolder) })
    : translate("responsibilityNoHolder", { responsibility: change.name });
}

const reviewOutcomeLabels: Record<ControlReviewOutcome, string> = {
  get confirmed_unchanged() { return controlText("confirmedUnchanged"); },
  get changed() { return controlText("changed"); },
  get not_applicable() { return controlText("notApplicableAnyMore"); },
  get needs_work() { return controlText("needsWork"); },
};

/** What a review of a control found, in words. */
export function controlReviewOutcomeText(event: ActivityEvent): string | null {
  return event.controlReviewOutcome === null ? null : reviewOutcomeLabels[event.controlReviewOutcome];
}

/** The evidence a member unlinked from a control or confirmed for it: its title, and a document's version. */
export function linkedEvidenceText(event: ActivityEvent): string | null {
  const linked = event.linkedEvidence;
  if (!linked) return null;
  return linked.version === null
    ? testTitle(linked.title)
    : `${linked.title}${controlText("versionText")} ${linked.version}`;
}

/** What the event set, and what it replaced where the server kept it (`old → new`): a role, a name or a review's outcome. */
export function changedValue(event: ActivityEvent): { label: string; value: string } | null {
  const outcome = controlReviewOutcomeText(event);
  if (outcome !== null) return { label: controlText("outcome"), value: outcome };
  if (event.nameChange) {
    const { previousName, currentName } = event.nameChange;
    return {
      label: translate("name"),
      value: translate("settingChange", { before: previousName ?? translate("personNoValue"), after: currentName }),
    };
  }
  if (event.customRoleName !== null) return { label: i18n.t("workspace-admin:settings.customRole"), value: event.customRoleName };
  if (!event.role) return null;
  const current = memberRoleLabel({ role: event.role, presets: event.presets ?? undefined });
  return {
    label: i18n.t("workspace-admin:members.role"),
    value: event.previousRole
      ? translate("settingChange", { before: memberRoleLabel({ role: event.previousRole, presets: event.previousPresets ?? undefined }), after: current })
      : current,
  };
}

/** The optional areas a change took off the menu and brought back: "Taken off the menu: Governance". */
export function areasChangeText(event: ActivityEvent): string | null {
  const change = event.areasChange;
  if (!change) return null;
  const names = (areas: readonly string[]) => HIDEABLE_AREAS.filter((area) => areas.includes(area)).map(areaLabel).join(", ");
  const off = names(change.hidden);
  const on = names(change.shown);
  return [off && translate("areasOff", { areas: off }), on && translate("areasOn", { areas: on })].filter(Boolean).join(" · ") || null;
}

const personDetailLabels: Record<components["schemas"]["PersonDetail"], string> = {
  get displayName() { return translate("name"); },
  get email() { return translate("personEmail"); },
  get department() { return translate("personDepartment"); },
};

/**
 * What a program change replaced (`old → new`), or each detail somebody corrected on a person: `Email: old → new`.
 * A reader who may not open People reads only which details were corrected.
 */
export function personChangeLines(event: ActivityEvent): string[] {
  const record = event.programRecord;
  if (record) {
    if (record.id === REFUSED_FILE) return [];
    if (record.previousName === null && record.currentName === null) return [];
    return [translate("settingChange", {
      before: record.previousName ?? translate("personNoValue"), after: record.currentName ?? translate("personNoValue"),
    })];
  }
  const change = event.personChange;
  if (!change) return [];
  const { previous, new: current } = change;
  if (!previous || !current) {
    return [translate("personCorrected", {
      details: change.changedFields.map((field) => personDetailLabels[field]).join(", "),
    })];
  }
  return change.changedFields.map((field) => `${personDetailLabels[field]}: ${translate("settingChange", {
    before: previous[field] ?? translate("personNoValue"), after: current[field] ?? translate("personNoValue"),
  })}`);
}

export function restoreDrillSummary(event: ActivityEvent): string | null {
  if (!event.restoreDrill) return null;
  const outcome = event.restoreDrill.verifyRecoveryPassed ? translate("recoveryVerified") : translate("recoveryCheckFailed");
  return translate("drillSummary", { outcome, duration: formatCount(event.restoreDrill.durationSeconds) });
}

/** The person's panel over People. The panel opens on the page of the list the person is on, so the name narrows it. */
function personHref(id: string, name: string): string {
  return peopleHref({ status: "all", q: name, peek: id });
}

/** A person without a name was erased, or the reader may not open People: only the number is left. */
function personTarget(id: string, name: string | null): NamedTarget {
  return { label: translate("person"), value: name ?? `#${id}`, link: name === null ? null : { href: personHref(id, name) } };
}

export type NamedTarget = {
  label: string;
  value: string;
  /** The event's own name already says what kind of record this is ("Change record created"), so only the value shows. */
  isKindSaid?: boolean;
  supporting?: boolean;
  machine?: boolean;
  link?: ActivityRecordLink | ActivityPageLink | null;
};

const unprovenStatusLabels = {
  keep: "visitorsReadCompliant",
  in_progress: "visitorsReadInProgress",
  unset: "visitorsReadName",
} as const;

const trustCenterChangedFieldLabels = {
  get title() { return translate("publicTitle"); },
  get summary() { return translate("publicSummary"); },
  get version() { return translate("versionLower"); },
  get access() { return translate("publicAccess"); },
  get valid_until() { return translate("validUntil"); },
} as const;

/**
 * Events whose name is a record's own change ("change_record_created", "incident_state_changed"): their one named
 * record is that record, so its kind label repeats the event's name. Events about a part of a record
 * ("risk_treatment_item_created", "incident_timeline_recorded"), a setting, an import and a kind whose own record is not
 * among the named targets (an asset) stay out, since their one named record may be another.
 */
const RECORD_OWN_EVENT = /^(?:governance|processing_activity|change_record|incident|vulnerability|policy_revision|risk|control|nonconformity|ad_hoc_task)_(?:created|recorded|updated|completed|closed|reopened|revised|retired|approved|rejected|implemented|not_carried_out|submitted|published|reviewed|signed|fixed|returned_to_draft|state_changed)$/;

/**
 * The event's records with the label of its one record marked as said when the event is that record's own change, so
 * a row reads "Change record created  Restrict forwarding…" and not "Change record created  Change record: Restrict…".
 */
export function namedTargetsOnce(event: ActivityEvent): NamedTarget[] {
  const named = namedTargets(event);
  const primary = named.filter((target) => !target.supporting);
  if (primary.length !== 1 || !RECORD_OWN_EVENT.test(event.kind)) return named;
  return named.map((target) => (target === primary[0] ? { ...target, isKindSaid: true } : target));
}

/** The name of the file the malware scan refused. There is no record to link: the file was never stored. */
export function refusedFileName(event: ActivityEvent): string | undefined {
  return event.programRecord?.id === REFUSED_FILE ? event.programRecord.displayName ?? undefined : undefined;
}

/** The records an event is about, by the title or name the server sent, paired with workspace links. */
export function namedTargets(event: ActivityEvent): NamedTarget[] {
  const named: NamedTarget[] = [];
  // A comment event names the record the comment is on; the comment's text stays with the record.
  if (event.recordComment !== null) {
    const noun = recordCommentNoun(event.recordComment.recordKind);
    named.push({
      label: noun.charAt(0).toLocaleUpperCase(i18n.language) + noun.slice(1),
      value: event.recordComment.recordTitle ?? translate("removedRecord", { record: noun }),
      link: recordCommentLink(event.recordComment),
    });
  }
  if (event.auditEngagementId !== null && event.auditEngagementTitle !== null) {
    named.push({
      label: translate("auditEngagement"),
      value: event.auditEngagementTitle,
      link: recordLinkFor("engagement", event.auditEngagementId, event),
    });
  }
  if (vendorReadEventLabels.has(event.kind) && event.vendorName !== null) {
    named.push({
      label: translate("vendor"),
      value: event.vendorName,
      link: recordLinkFor("vendor", event.auditItemId, event),
    });
  }
  if (event.kind === rosterDecisionKind && event.googleAdministrator !== null) {
    named.push({ label: translate("administrator"), value: event.googleAdministrator });
  }
  if (event.kind === rosterDecisionKind && event.googleRosterDecision !== null) {
    named.push({ label: translate("decision"), value: rosterDecisionLabels[event.googleRosterDecision], supporting: true });
  }
  if (event.kind === rosterDecisionKind && event.googleRosterReason !== null) {
    named.push({ label: translate("reason"), value: event.googleRosterReason, supporting: true });
  }
  if (event.googleCloudResource !== null) {
    named.push({ label: translate("projectOrFolder"), value: event.googleCloudResource });
  }
  if (event.googleCloudExclusionReason !== null) {
    named.push({ label: translate("leftOutReason"), value: event.googleCloudExclusionReason, supporting: true });
  }
  // A pushed result's check carries its rule's title, so the rule names it once.
  if (event.checkTitle !== null && event.customRuleTitle === null) {
    named.push({
      label: translate("check"),
      value: testTitle(event.checkTitle),
      link: recordLinkFor("check", event.checkId, event),
    });
  }
  if (event.externalFindingTitle !== null) {
    named.push({
      label: translate("externalFinding"),
      value: event.externalFindingTitle,
      link: recordLinkFor("finding", event.externalFindingId, event),
    });
  }
  if (event.riskTitle !== null) {
    named.push({
      label: translate("risk"),
      value: event.riskTitle,
      link: recordLinkFor("risk", event.riskId, event),
    });
  }
  if (event.incidentTitle !== null) {
    named.push({
      label: translate("incident"),
      value: event.incidentTitle,
      link: recordLinkFor("incident", event.incidentId, event),
    });
  }
  if (event.changeRecordTitle !== null) {
    named.push({
      label: translate("changeRecord"),
      value: event.changeRecordTitle,
      link: recordLinkFor("change", event.changeRecordId, event),
    });
  }
  if (event.vulnerabilityTitle !== null) {
    named.push({
      label: translate("vulnerability"),
      value: event.vulnerabilityTitle,
      link: recordLinkFor("vulnerability", event.vulnerabilityId, event),
    });
  }
  if (event.dsrRef !== null) {
    named.push({
      label: translate("dataSubjectRequest"),
      value: event.dsrRef,
      link: recordLinkFor("dsr", event.auditItemId, event),
    });
  }
  if (event.internalAuditTitle !== null) {
    named.push({
      label: translate("internalAudit"),
      value: event.internalAuditTitle,
      link: recordLinkFor("internal_audit", event.auditItemId, event),
    });
  }
  if (event.managementReviewTitle !== null) {
    named.push({
      label: translate("managementReview"),
      value: event.managementReviewTitle,
      link: recordLinkFor("management_review", event.auditItemId, event),
    });
  }
  if (event.nonconformityTitle !== null) {
    named.push({
      label: translate("nonconformity"),
      value: event.nonconformityTitle,
      link: recordLinkFor("nonconformity", event.auditItemId, event),
    });
  }
  if (event.taskTitle !== null) named.push({ label: i18n.t("taskSync.task"), value: event.taskTitle, link: taskLink(event) });
  if (event.evidenceRequestPrompt !== null) named.push({ label: translate("evidenceRequest"), value: event.evidenceRequestPrompt });
  if (event.controlTitle !== null) {
    named.push({
      label: translate("control"),
      value: withNumber(event.controlTitle, translate("revisionLower"), event.controlRevision),
      link: recordLinkFor("control", event.controlId, event),
    });
  }
  if (event.policyTitle !== null) {
    named.push({
      label: translate("policy"),
      value: withNumber(event.policyTitle, translate("revisionLower"), event.policyRevision),
      link: recordLinkFor("policy", event.policyId, event),
    });
  }
  if (event.documentTitle !== null) {
    named.push({
      label: translate("document"),
      value: withNumber(event.documentTitle, translate("versionLower"), event.documentVersion),
      link: recordLinkFor("document", event.documentId, event),
    });
  } else if (event.kind.startsWith("trust_center_")) {
    named.push({
      label: translate("trustCenter"),
      value: translate("trustCenter"),
      link: recordLinkFor("trust_center", null, event),
    });
  }
  if (event.trustCenterDocumentUpdate !== null) {
    const { changedFields, previousDocumentVersion } = event.trustCenterDocumentUpdate;
    const changed = changedFields.map((field) => trustCenterChangedFieldLabels[field]).join(", ");
    named.push({
      label: translate("updated"),
      value: previousDocumentVersion !== null
        ? translate("previousVersion", { changed, version: formatCount(previousDocumentVersion) })
        : changed,
      supporting: true,
    });
  }
  if (event.trustCenterUnprovenStatus !== null) {
    named.push({
      label: translate("visitorsRead"),
      value: translate(unprovenStatusLabels[event.trustCenterUnprovenStatus]),
      supporting: true,
    });
  }
  if (event.trustCenterUnstamped) {
    named.push({ label: translate("requesterName"), value: translate("requesterNotNamed"), supporting: true });
  }
  if (event.statementTitle !== null) {
    named.push({
      label: translate("statement"),
      value: event.statementTitle,
      link: recordLinkFor("statement", event.applicabilityStatementId, event),
    });
  }
  if (event.accessReviewId !== null) {
    named.push({
      label: translate("accessReview"),
      value: `#${event.accessReviewId}`,
      link: { href: accessReviewsHref({ reviewId: event.accessReviewId }) },
    });
  }
  if (event.programRecord && event.programRecord.id !== ACCESS_DEADLINE) {
    const { id, displayName: name } = event.programRecord;
    if (id === REFUSED_FILE) {
      if (name !== null) named.push({ label: translate("refusedFile"), value: name });
      if (event.programRecord.currentName !== null) {
        named.push({ label: translate("scanFinding"), value: event.programRecord.currentName });
      }
    } else if (event.kind.startsWith("framework_") || event.kind === "evidence_exported") {
      named.push({ label: translate("framework"), value: name ?? `#${id}`, link: { href: workspaceHref("frameworks") } });
    } else if (event.kind.startsWith("custom_list_")) {
      named.push({ label: translate("ownList"), value: name ?? `#${id}`, link: null });
    } else if (event.kind.startsWith("asset_")) {
      named.push({
        label: translate("asset"),
        value: name ?? `#${id}`,
        link: name === null ? null : { href: assetRecordHref(id) },
      });
    } else {
      named.push(personTarget(id, name));
    }
  }
  if (event.personChange) {
    named.push(personTarget(event.personChange.personId, event.personChange.displayName));
  }
  if (event.scopeEntryName !== null) {
    named.push({
      label: translate("scopeEntry"),
      value: event.scopeEntryName,
      link: recordLinkFor("scope_entry", event.scopeEntryId, event),
    });
  }
  if (event.customRuleTitle !== null) {
    named.push({
      label: translate("customRule"),
      value: event.customRuleTitle,
      link: recordLinkFor("custom_rule", event.customRuleId, event),
    });
  }
  // A setting change names its test beside the setting and its values.
  if (event.testTitle !== null && event.testSettingBefore === null) {
    named.push({ label: translate("test"), value: testTitle(event.testTitle), link: recordLinkFor("test", event.testRuleId, event) });
  }
  if (event.iso27001SoaTitle !== null) named.push({ label: translate("iso27001SoA"), value: event.iso27001SoaTitle });
  if (event.riskSnapshotTitle !== null) named.push({ label: translate("riskSnapshot"), value: event.riskSnapshotTitle });
  if (event.riskTreatmentItemTitle !== null) {
    named.push({ label: translate("treatmentPlanItem"), value: event.riskTreatmentItemTitle });
  }
  if (event.ismsObjectiveTitle !== null) named.push({ label: translate("ismsObjective"), value: event.ismsObjectiveTitle });
  if (event.newHireName !== null) {
    named.push({ label: translate("newHire"), value: event.newHireName, link: newHireLink(event) });
  }
  if (event.processingActivityName !== null) {
    named.push({ label: translate("processingActivity"), value: event.processingActivityName, link: processingActivityLink(event) });
  }
  if (event.governanceRecordTitle !== null) {
    const href = governanceRecordHref(event);
    named.push({ label: translate("governanceRecord"), value: event.governanceRecordTitle, link: href === null ? null : { href } });
  }
  if (event.apiTokenName !== null) {
    named.push({
      label: translate("apiToken"),
      value: event.apiTokenName,
      supporting: named.length > 0,
      link: recordLinkFor("api_token", null, event),
    });
  }
  if (event.serviceGrant) {
    const [kind, id] = event.serviceGrant.split(":");
    const label = kind === "rule" ? translate("customRule")
      : kind === "control" ? translate("control") : translate("requestNoun");
    if (id) named.push({ label, value: id, supporting: true });
  }
  if (event.apiTokenRefusal !== null) {
    named.push({ label: translate("reason"), value: apiTokenRefusalLabels[event.apiTokenRefusal], supporting: true });
  }
  if (event.aiAssistantTool !== null) {
    named.push({ label: translate("tool"), value: event.aiAssistantTool, supporting: true });
  }
  if (event.lifecycleEvent !== null) {
    named.push(...lifecycleTargets(event));
  }
  return named;
}

const DENIAL_REASON_LABELS: Record<string, string> = {
  get withdrawn() { return translate("withdrawnRecord"); },
  get unredacted_export_restricted() { return translate("redactedOnly"); },
};

const LIFECYCLE_TARGET_KIND_LABELS: Record<string, string> = {
  get document_version() { return translate("documentVersion"); },
  get check_receipt() { return translate("checkReceipt"); },
  get external_report() { return translate("externalReport"); },
};

function nonEmptyMetadataText(metadata: Record<string, unknown>, key: string): string | null {
  const value = metadata[key];
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

function lifecycleHumanTitle(
  event: ActivityEvent,
  metadata: Record<string, unknown>,
  targetKind: string | null,
): string | null {
  const fromMetadata = nonEmptyMetadataText(metadata, "recordTitle")
    ?? nonEmptyMetadataText(metadata, "documentTitle")
    ?? nonEmptyMetadataText(metadata, "checkTitle")
    ?? nonEmptyMetadataText(metadata, "reportTitle");
  if (fromMetadata) return fromMetadata;
  if (targetKind === "check_receipt" && event.checkTitle) return testTitle(event.checkTitle);
  if (targetKind === "document_version" && event.documentTitle) {
    return withNumber(event.documentTitle, translate("versionLower"), event.documentVersion);
  }
  if (targetKind === "external_report" && event.externalFindingTitle) return event.externalFindingTitle;
  return null;
}

function lifecycleTargets(event: ActivityEvent): NamedTarget[] {
  const detail = event.lifecycleEvent;
  if (!detail) return [];
  const primary: NamedTarget[] = [];
  const supporting: NamedTarget[] = [];
  const { metadata } = detail;

  if (detail.evidenceClass) {
    const classTarget: NamedTarget = {
      label: translate("evidenceClass"),
      value: evidenceClassLabel(detail.evidenceClass),
      supporting: event.kind !== "retention_rule_updated",
    };
    if (classTarget.supporting) {
      supporting.push(classTarget);
    } else {
      primary.push(classTarget);
    }
  }

  if (event.kind === "retention_rule_updated") {
    if (detail.targetRef === "notices") {
      primary.push({ label: translate("evidenceClass"), value: evidenceClassLabel("notices") });
    }
    const days = metadata.retentionDays;
    supporting.push({
      label: translate("retentionPeriod"),
      value: isPositiveSafeInteger(days) ? formatRetentionDays(days) : translate("notSet"),
      supporting: true,
    });
  } else if (event.kind === "retention_run_completed") {
    const deleted = isNonNegativeSafeInteger(metadata.deletedCount) ? metadata.deletedCount : null;
    const held = isNonNegativeSafeInteger(metadata.heldCount) ? metadata.heldCount : null;
    if (deleted !== null) {
      supporting.push({
        label: translate("result"),
        value: held === null
          ? translate("retentionDeleted", { value: formatCount(deleted) })
          : translate("retentionResult", { deleted: formatCount(deleted), held: formatCount(held) }),
        supporting: true,
      });
    }
  } else if (event.kind === "legal_hold_placed" || event.kind === "legal_hold_released") {
    const holdTitle = nonEmptyMetadataText(metadata, "title");
    if (holdTitle) {
      primary.push({ label: translate("hold"), value: holdTitle });
    }
    const recordTitle = nonEmptyMetadataText(metadata, "recordTitle");
    const recordId = nonEmptyMetadataText(metadata, "recordId");
    if (recordTitle) {
      supporting.push({ label: translate("record"), value: recordTitle, supporting: true });
    } else if (recordId) {
      supporting.push({ label: translate("record"), value: recordId, supporting: true, machine: true });
    } else if (metadata.scope === "class") {
      supporting.push({ label: translate("scope"), value: translate("entireEvidenceClass"), supporting: true });
    }
  } else if (event.kind === "evidence_redacted") {
    if (detail.targetRef) {
      const kindLabel = (detail.targetKind && LIFECYCLE_TARGET_KIND_LABELS[detail.targetKind]) ?? translate("record");
      const humanTitle = lifecycleHumanTitle(event, metadata, detail.targetKind);
      primary.push(
        humanTitle
          ? { label: kindLabel, value: humanTitle }
          : { label: kindLabel, value: detail.targetRef, machine: true },
      );
    }
    if (Array.isArray(metadata.redactedFields)) {
      const fields = metadata.redactedFields.filter((f): f is string => typeof f === "string" && f.trim().length > 0);
      if (fields.length > 0) {
        supporting.push({ label: translate("redactedFields"), value: fields.join(", "), supporting: true });
      }
    }
  } else if (event.kind === "audit_export_restriction_updated") {
    if (Array.isArray(metadata.restrictedExportClasses)) {
      const classes = metadata.restrictedExportClasses
        .filter((entry): entry is string => typeof entry === "string")
        .map((entry) => (isRestrictedExportClass(entry) ? restrictedExportClassLabel(entry) : entry));
      supporting.push({
        label: translate("restrictedExports"),
        value: classes.length > 0 ? classes.join(", ") : translate("none"),
        supporting: true,
      });
    }
  } else if (event.kind === "audit_record_withdrawn" || event.kind === "audit_record_access_denied") {
    if (detail.targetRef) {
      const kindLabel = (detail.targetKind && LIFECYCLE_TARGET_KIND_LABELS[detail.targetKind]) ?? translate("record");
      const humanTitle = lifecycleHumanTitle(event, metadata, detail.targetKind);
      primary.push(
        humanTitle
          ? { label: kindLabel, value: humanTitle }
          : { label: kindLabel, value: detail.targetRef, machine: true },
      );
    }
  } else if (event.kind === "dsr_erasure_executed") {
    if (detail.targetRef) {
      primary.push({ label: translate("dsr"), value: `#${detail.targetRef}` });
    }
    const tombstoned = isNonNegativeSafeInteger(metadata.tombstonedCount) ? metadata.tombstonedCount : null;
    const retained = isNonNegativeSafeInteger(metadata.retainedCount) ? metadata.retainedCount : null;
    if (tombstoned !== null && retained !== null) {
      supporting.push({
        label: translate("result"),
        value: translate("erasureResult", { deleted: formatCount(tombstoned), retained: formatCount(retained) }),
        supporting: true,
      });
    }
    if (metadata.auditFigureLost === true) {
      supporting.push({ label: translate("auditFigure"), value: translate("auditFigureLost"), supporting: true });
    }
  }

  if (detail.reason) {
    const formattedReason = event.kind === "audit_record_access_denied"
      ? (DENIAL_REASON_LABELS[detail.reason] ?? detail.reason)
      : detail.reason;
    supporting.push({ label: translate("reason"), value: formattedReason, supporting: true });
  }

  return [...primary, ...supporting];
}

export type IdTarget = {
  field: string;
  label: string;
  value: string;
  missingRecord: boolean;
};
/**
 * Targets the server could not name, still shown by ID; a missing title for a primary record
 * signals that the record no longer exists in the workspace.
 */
export function idTargets(event: ActivityEvent): IdTarget[] {
  const named = new Set<string>();
  if (event.auditEngagementTitle !== null) named.add("auditEngagementId");
  if (event.checkTitle !== null) named.add("checkId");
  if (event.externalFindingTitle !== null) named.add("externalFindingId");
  if (event.controlTitle !== null) { named.add("controlId"); named.add("controlRevision"); }
  if (event.policyTitle !== null) { named.add("policyId"); named.add("policyRevision"); }
  if (event.documentTitle !== null) { named.add("documentId"); named.add("documentVersion"); }
  if (event.statementTitle !== null) named.add("applicabilityStatementId");
  if (event.scopeEntryName !== null) named.add("scopeEntryId");
  if (event.incidentTitle !== null) named.add("incidentId");
  if (event.changeRecordTitle !== null) named.add("changeRecordId");
  if (event.vulnerabilityTitle !== null) named.add("vulnerabilityId");
  if (event.customRuleTitle !== null) named.add("customRuleId");
  const auditItemNamed = event.vendorName !== null
    || event.dsrRef !== null
    || event.internalAuditTitle !== null
    || event.managementReviewTitle !== null
    || event.nonconformityTitle !== null
    || event.iso27001SoaTitle !== null
    || event.riskSnapshotTitle !== null
    || event.riskTreatmentItemTitle !== null
    || event.ismsObjectiveTitle !== null
    || event.newHireName !== null
    || event.processingActivityName !== null
    || event.governanceRecordTitle !== null
    || event.responsibility !== null;
  return targets.flatMap(([label, field, isPrimaryRecord]): IdTarget[] => {
    const value = event[field];
    if (value === null || named.has(field)) return [];
    if (field === "auditItemId") {
      if (auditItemNamed) return [];
      if (event.kind === "audit_policy_roster_read" && event.policyTitle !== null) return [];
      if (event.kind === "audit_incident_read" && event.incidentId !== null) return [];
      if (changeRecordEvents.has(event.kind)) return [];
      if (reviewerEventKinds.has(event.kind)) return [];
      if (event.kind === controlReviewed) return [];
      if (event.kind === rosterDecisionKind) return [];
      if (event.googleCloudResource !== null) return [];
      if (event.kind === oktaRosterDecisionKind) return [];
      if (event.kind === entraRosterDecisionKind) return [];
      if (checkExceptionEventLabels.has(event.kind)) return [];
      if (REVISION_FINGERPRINT.test(String(value))) return [];
      if (vendorReadEventLabels.has(event.kind)) {
        return [{ field, label: translate("vendor"), value: String(value), missingRecord: true }];
      }
      if (isDsrEventKind(event.kind)) {
        return [{ field, label: translate("dataSubjectRequest"), value: String(value), missingRecord: true }];
      }
      if (isInternalAuditEventKind(event.kind)) {
        return [{ field, label: translate("internalAudit"), value: String(value), missingRecord: true }];
      }
      if (isManagementReviewEventKind(event.kind)) {
        return [{ field, label: translate("managementReview"), value: String(value), missingRecord: true }];
      }
      if (isNonconformityEventKind(event.kind)) {
        return [{ field, label: translate("nonconformity"), value: String(value), missingRecord: true }];
      }
      if (isProcessingEventKind(event.kind)) return [];
    }
    return [{ field, label: translate(label), value: String(value), missingRecord: isPrimaryRecord }];
  });
}
