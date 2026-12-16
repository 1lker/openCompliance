import { i18n } from "../i18n";
import { isRestrictedExportClass, restrictedExportClassLabel } from "../audit-engagements/helpers";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import {
  evidenceClassLabel,
  formatRetentionDays,
  SYSTEM_RETENTION_ACTOR,
  SYSTEM_RETENTION_ACTOR_LABEL,
} from "../evidence-retention/types";
import { isNonNegativeSafeInteger, isPositiveSafeInteger } from "../shared/decoders";
import { stateValueText, type SettingState } from "../test-catalog/settings";
import { TRUST_CENTER_ACTOR, trustCenterActor } from "../trust-center/privacyActor";
import { controlEventLabels } from "./controlEventLabels";
import {
  isDsrEventKind,
  isInternalAuditEventKind,
  isManagementReviewEventKind,
  isNonconformityEventKind,
  isProcessingEventKind,
  recordCommentLink,
  recordCommentNoun,
  recordLinkFor,
  type ActivityRecordLink,
} from "./recordLinks";
import {
  auditPolicyEventLabels,
  auditStatementRead,
  checkExceptionEventLabels,
  documentEventLabels,
  exampleRoleSwitched,
  policyEventLabels,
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
import { vendorReadEventLabels } from "./vendorEventLabels";

const syncKinds = new Set([
  "linear_sync", "asana_sync", "linear_conflict", "asana_conflict",
  "slack_conflict", "slack_completed", "slack_acknowledged",
]);

const labels = new Map<string, string | (() => string)>([
  ...Array.from(syncKinds, (kind): [string, () => string] => [kind, () => i18n.t(`taskSync.${kind}`)]),
  ...controlEventLabels,
  ...checkExceptionEventLabels,
  ...riskAcceptanceEventLabels,
  ...riskLifecycleEventLabels,
  ...riskRevisionEventLabels,
  ...policyEventLabels,
  ...auditPolicyEventLabels,
  ...documentEventLabels,
  ...vendorReadEventLabels,
  ...recordCommentEventLabels,
  ["access_issued", "Access granted"],
  ["access_revoked", "Access revoked"],
  ["api_token_created", "API token created"],
  ["scim_sync", () => i18n.t("scim:scim_sync")],
  ["scim_contact_changed", () => i18n.t("scim:scim_contact_changed")],
  ["scim_mapping_changed", () => i18n.t("scim:scim_mapping_changed")],
  ["api_token_revoked", "API token revoked"],
  ["api_token_refused", "API token refused"],
  ["api_token_records_read", () => i18n.t("automation.events.api_token_records_read")],
  ["api_token_evidence_requested", () => i18n.t("automation.events.api_token_evidence_requested")],
  ["api_token_connector_requested", () => i18n.t("automation.events.api_token_connector_requested")],
  ["api_token_handoff_requested", () => i18n.t("automation.events.api_token_handoff_requested")],
  ["api_token_status_read", "Status read with an API token"],
  ["ai_drafting_settings_read", "AI drafting settings viewed"],
  ["ai_drafting_settings_saved", "AI drafting settings saved"],
  ["ai_drafting_test_requested", "AI drafting connection test requested"],
  ["ai_policy_draft_requested", "Policy draft requested"],
  ["ai_answer_requested", "Security answer suggestion requested"],
  ["ai_assistant_read", "Read by an AI assistant"],
  ["ai_assistant_access_changed", "AI assistant access turned on or off"],
  ["ai_assistant_write", "Changed by an AI assistant"],
  ["ai_assistant_write_refused", "AI assistant change refused"],
  ["api_token_result_pushed", "Self-reported result pushed with an API token"],
  ["api_token_change_recorded", "Change record pushed with an API token"],
  ["test_setting_changed", "Test setting changed"],
  ["custom_rule_created", "Custom rule defined"],
  ["custom_rule_revised", "Custom rule edited"],
  ["custom_rule_retired", "Custom rule retired"],
  ["aws_schedule_configured", "AWS schedule updated"],
  ["azure_schedule_configured", "Azure schedule updated"],
  ["entra_roster_changed", "Microsoft Entra ID roster decision recorded"],
  ["entra_schedule_configured", "Microsoft Entra ID schedule updated"],
  ["member_added", "Member added"],
  ["custom_role_created", "Custom role created"],
  ["custom_role_deleted", "Custom role deleted"],
  ["custom_role_assigned", "Custom role assigned"],
  ["custom_role_removed", "Custom role removed"],
  ["member_role_changed", "Member role changed"],
  ["member_language_changed", () => i18n.t("account.changed")],
  ["workspace_language_changed", () => i18n.t("workspaceLanguage.changed")],
  ["workspace_name_changed", "Workspace name changed"],
  ["workspace_website_changed", "Workspace website changed"],
  ["workspace_logo_changed", "Workspace logo changed"],
  ["policy_audience_group_updated", "Policy audience group updated"],
  [statementExported, "Statement exported"],
  [auditStatementRead, "Pinned statement viewed"],
  [scopeFirstDayCorrected, "Scope entry first day corrected"],
  ["audit_github_window_sample_pinned", "Audit collection window pinned"],
  ["audit_check_read", "Pinned check viewed"],
  ["audit_engagement_created", "Audit engagement created"],
  ["audit_engagement_assurance_set", "Audit type and scope stated"],
  ["audit_engagement_evidence_added", "Evidence added to an audit engagement"],
  ["audit_engagement_read", "Audit engagement viewed"],
  ["audit_engagement_revoked", "Audit engagement revoked"],
  ["audit_reviewer_invited", "Reviewer invited to an audit engagement"],
  ["audit_reviewer_removed", "Reviewer removed from an audit engagement"],
  ["audit_engagement_released", "Audit engagement released to the audit team"],
  ["audit_access_extended", "Audit team access extended"],
  ["audit_engagement_completed", "Audit engagement completed"],
  ["audit_engagement_reopened", "Audit engagement reopened"],
  ["audit_feedback_read", "Audit feedback viewed"],
  ["audit_feedback_recorded", "Audit feedback recorded"],
  ["audit_handoff_exported", "Audit handoff exported"],
  ["handoff_signing_key_created", "Handoff signing key created"],
  ["handoff_signing_key_rotated", "Handoff signing key rotated"],
  ["audit_manual_evidence_read", "Pinned manual evidence viewed"],
  ["audit_report_read", "Pinned external report viewed"],
  ["iso27001_soa_draft_created", "ISO 27001 Statement of Applicability draft created"],
  ["iso27001_soa_draft_updated", "ISO 27001 Statement of Applicability draft updated"],
  ["iso27001_soa_approved", "ISO 27001 Statement of Applicability approved"],
  ["iso27001_soa_exported", "ISO 27001 Statement of Applicability exported"],
  ["risk_method_updated", "Risk assessment method updated"],
  ["risk_treatment_item_created", "Risk treatment plan item added"],
  ["risk_treatment_item_updated", "Risk treatment plan item updated"],
  [riskTreatmentItemCancelled, "Risk treatment plan item cancelled"],
  ["risk_snapshot_created", "Risk assessment snapshot frozen"],
  ["risk_snapshot_exported", "Risk assessment snapshot exported"],
  ["isms_objective_recorded", "ISMS objective recorded"],
  ["governance_recorded", i18n.t("governance.saved")],
  ["isms_register_recorded", "ISMS register recorded"],
  ["isms_register_suggestion_dismissed", "ISMS register suggestion dismissed"],
  ["isms_register_suggestion_restored", "ISMS register suggestion restored"],
  ["isms_register_approved", "ISMS register approved"],
  ["isms_register_exported", "ISMS register exported"],
  ["hipaa_sra_assessment_created", "HIPAA security risk assessment created"],
  ["hipaa_sra_version_completed", "HIPAA security risk assessment version completed"],
  ["hipaa_sra_version_started", "HIPAA security risk assessment version started"],
  ["hipaa_sra_risk_linked", "HIPAA threat linked to a risk"],
  ["hipaa_sra_exported", "HIPAA security risk assessment exported"],
  ["audit_iso27001_soa_selected", "ISO 27001 Statement of Applicability selected for audit"],
  ["audit_iso27001_soa_removed", "ISO 27001 Statement of Applicability removed from audit"],
  ["audit_iso27001_soa_read", "Selected ISO 27001 Statement of Applicability viewed"],
  ["audit_risk_snapshot_selected", "Risk assessment snapshot selected for audit"],
  ["audit_risk_snapshot_removed", "Risk assessment snapshot removed from audit"],
  ["audit_risk_snapshot_read", "Selected risk assessment snapshot viewed"],
  ["audit_population_generated", "Audit population generated"],
  ["audit_population_released", "Audit population shared with the audit team"],
  ["audit_population_read", "Audit population viewed"],
  ["audit_population_exported", "Audit population exported"],
  ["audit_population_sample_drawn", "Audit samples drawn"],
  ["audit_request_created", "Audit request made"],
  ["audit_requests_imported", "Audit requests imported"],
  ["audit_request_assigned", "Audit request assigned"],
  ["audit_request_message_posted", "Audit request message posted"],
  ["audit_request_answer_prepared", "Audit request answer prepared"],
  ["audit_request_answer_sent", "Audit request answer sent"],
  ["audit_request_accepted", "Audit request answer accepted"],
  ["audit_request_returned", "Audit request answer returned"],
  ["audit_request_withdrawn", "Audit request withdrawn"],
  ["audit_request_attachment_read", "Audit request attachment downloaded"],
  ["evidence_exported", "Evidence exported"],
  ["evidence_read", "Evidence viewed"],
  ["external_finding_created", "External finding created"],
  ["external_finding_updated", "External finding edited"],
  ["external_finding_read", "External finding viewed"],
  ["external_report_recorded", "External report recorded"],
  [reportFileDownloaded, "External report file downloaded"],
  ["check_draft_generated", "Follow-up draft generated"],
  ["check_draft_edited", "Follow-up draft edited"],
  ["check_draft_approved", "Follow-up draft approved"],
  ["check_draft_dismissed", "Follow-up draft dismissed"],
  ["connector_scope_changed", "Connector scope changed"],
  ["connector_secret_rotated", "Connector credentials rotated"],
  ["connector_disconnected", "Connector disconnected"],
  ["connector_reconnected", "Connector reconnected"],
  ["email_domain_added", "Email domain added"],
  ["email_domain_updated", "Email domain updated"],
  ["email_domain_removed", "Email domain removed"],
  ["email_domain_schedule_changed", "Email domain schedule updated"],
  ["github_evidence_captured", "GitHub evidence captured"],
  ["github_remediation_assigned", "GitHub remediation assigned"],
  ["github_remediation_verified", "GitHub remediation verified"],
  ["github_remediation_migrated", "GitHub remediation moved to connector remediation"],
  ["github_repository_out_of_scope", "GitHub repository marked out of scope"],
  ["github_repository_selected", "GitHub repository selected"],
  ["github_schedule_configured", "GitHub schedule updated"],
  ["github_window_collected", "GitHub collection window recorded"],
  ["google_cloud_schedule_configured", "Google Cloud schedule updated"],
  ["google_roster_changed", "Google Workspace roster decision recorded"],
  ["google_schedule_configured", "Google Workspace schedule updated"],
  ["google_workspace_collected", "Google Workspace collection recorded"],
  ["google_workspace_consented", "Google Workspace access approved"],
  ["google_workspace_disconnected", "Google Workspace disconnected"],
  ["jumpcloud_collected", "JumpCloud tests ran"],
  ["jumpcloud_connected", "JumpCloud connected"],
  ["jumpcloud_disconnected", "JumpCloud disconnected"],
  ["jumpcloud_schedule_configured", "JumpCloud schedule updated"],
  ["intune_collected", "Microsoft Intune check run"],
  ["intune_schedule_configured", "Microsoft Intune schedule updated"],
  ["jamf_pro_collected", "Jamf Pro check run"],
  ["jamf_pro_schedule_configured", "Jamf Pro schedule updated"],
  ["kandji_collected", "Kandji (Iru) check run"],
  ["kandji_schedule_configured", "Kandji (Iru) schedule updated"],
  ["crowdstrike_falcon_collected", "CrowdStrike Falcon check run"],
  ["crowdstrike_falcon_schedule_configured", "CrowdStrike Falcon schedule updated"],
  ["microsoft_defender_endpoint_collected", "Microsoft Defender for Endpoint check run"],
  ["microsoft_defender_endpoint_schedule_configured", "Microsoft Defender for Endpoint schedule updated"],
  ["datadog_collected", "Datadog check run"],
  ["datadog_schedule_configured", "Datadog schedule updated"],
  ["knowbe4_collected", "KnowBe4 check run"],
  ["knowbe4_schedule_configured", "KnowBe4 schedule updated"],
  ["onepassword_collected", "1Password check run"],
  ["onepassword_schedule_configured", "1Password schedule updated"],
  ["pagerduty_collected", "PagerDuty check run"],
  ["pagerduty_schedule_configured", "PagerDuty schedule updated"],
  ["jira_collected", "Jira Cloud check run"],
  ["jira_schedule_configured", "Jira Cloud schedule updated"],
  ["linear_collected", "Linear check run"],
  ["linear_schedule_configured", "Linear schedule updated"],
  ["snyk_collected", "Snyk check run"],
  ["snyk_schedule_configured", "Snyk schedule updated"],
  ["sophos_central_collected", "Sophos Central check run"],
  ["sophos_central_schedule_configured", "Sophos Central schedule updated"],
  ["fleet_collected", "Fleet check run"],
  ["fleet_schedule_configured", "Fleet schedule updated"],
  ["asset_recorded", "Asset recorded"],
  ["asset_updated", "Asset updated"],
  ["asset_retired", "Asset retired"],
  ["ad_hoc_task_recorded", "Task recorded"],
  ["work_marked_not_relevant", "Marked not relevant"],
  ["snowflake_collected", "Snowflake check run"],
  ["snowflake_schedule_configured", "Snowflake schedule updated"],
  ["tenable_vm_collected", "Tenable VM check run"],
  ["tenable_vm_schedule_configured", "Tenable VM schedule updated"],
  ["qualys_vmdr_collected", "Qualys VMDR check run"],
  ["qualys_vmdr_schedule_configured", "Qualys VMDR schedule updated"],
  ["oidc_identity_linked", "Identity linked"],
  ["oidc_policy_invalidated", "Sign-in sessions ended by identity provider policy change"],
  ["sign_in_throttled", "Sign-in attempts throttled"],
  ["okta_collected", "Okta check run"],
  ["okta_roster_changed", "Okta roster decision recorded"],
  ["okta_schedule_configured", "Okta schedule updated"],
  ["framework_draft_saved", "Custom framework draft saved"],
  ["framework_draft_discarded", "Custom framework draft discarded"],
  ["framework_edition_published", "Custom framework edition published"],
  ["prowler_framework_suggestion_decided", "Prowler framework suggestion decided"],
  ["prowler_import_settings_updated", "Prowler import settings updated"],
  ["prowler_scan_imported", "Prowler scan imported"],
  ["prowler_scan_source_downloaded", "Prowler scan source downloaded"],
  ["rippling_collected", "Rippling check run"],
  ["rippling_schedule_configured", "Rippling schedule updated"],
  ["bamboohr_collected", "BambooHR check run"],
  ["bamboohr_schedule_configured", "BambooHR schedule updated"],
  ["deel_collected", "Deel check run"],
  ["deel_schedule_configured", "Deel schedule updated"],
  ["people_joins_screening_imported", "Pre-employment screening import recorded"],
  ["people_joins_training_imported", "Training completion import recorded"],
  ["people_joins_collected", "People joins check run"],
  ["supabase_collected", "Supabase check run"],
  ["supabase_schedule_configured", "Supabase schedule updated"],
  ["vercel_collected", "Vercel check run"],
  ["vercel_schedule_configured", "Vercel schedule updated"],
  ["cloudflare_collected", "Cloudflare check run"],
  ["cloudflare_schedule_configured", "Cloudflare schedule updated"],
  ["netlify_collected", "Netlify check run"],
  ["netlify_schedule_configured", "Netlify schedule updated"],
  ["heroku_connected", "Heroku connected"],
  ["heroku_disconnected", "Heroku disconnected"],
  ["heroku_collected", "Heroku check run"],
  ["heroku_schedule_configured", "Heroku schedule updated"],
  ["render_connected", "Render connected"],
  ["render_disconnected", "Render disconnected"],
  ["render_collected", "Render check run"],
  ["render_schedule_configured", "Render schedule updated"],
  ["digitalocean_connected", "DigitalOcean connected"],
  ["digitalocean_disconnected", "DigitalOcean disconnected"],
  ["digitalocean_collected", "DigitalOcean check run"],
  ["digitalocean_schedule_configured", "DigitalOcean schedule updated"],
  ["mongodb_atlas_connected", "MongoDB Atlas connected"],
  ["mongodb_atlas_disconnected", "MongoDB Atlas disconnected"],
  ["mongodb_atlas_collected", "MongoDB Atlas check run"],
  ["mongodb_atlas_schedule_configured", "MongoDB Atlas schedule updated"],
  ["azure_devops_connected", "Azure DevOps connected"],
  ["azure_devops_disconnected", "Azure DevOps disconnected"],
  ["azure_devops_collected", "Azure DevOps check run"],
  ["azure_devops_schedule_configured", "Azure DevOps schedule updated"],
  ["azure_devops_repository_decided", "Azure DevOps repository decision recorded"],
  ["azure_devops_retrospective_approved", "Azure DevOps retrospective approval recorded"],
  ["bitbucket_connected", "Bitbucket Cloud connected"],
  ["bitbucket_disconnected", "Bitbucket Cloud disconnected"],
  ["bitbucket_collected", "Bitbucket Cloud check run"],
  ["bitbucket_schedule_configured", "Bitbucket Cloud schedule updated"],
  ["bitbucket_repository_decided", "Bitbucket Cloud repository decision recorded"],
  ["bitbucket_retrospective_approved", "Bitbucket Cloud retrospective approval recorded"],
  ["bitbucket_manual_evidence_recorded", "Bitbucket Cloud manual evidence recorded"],
  ["gitlab_connected", "GitLab connected"],
  ["gitlab_disconnected", "GitLab disconnected"],
  ["gitlab_collected", "GitLab check run"],
  ["gitlab_schedule_configured", "GitLab schedule updated"],
  ["gitlab_project_decided", "GitLab project decision recorded"],
  ["gitlab_retrospective_approved", "GitLab retrospective approval recorded"],
  ["review_disposition_recorded", "Review disposition recorded"],
  ["review_follow_up_opened", "Review follow-up opened"],
  ["review_follow_up_responded", "Review follow-up response recorded"],
  ["review_follow_up_resolved", "Review follow-up resolved"],
  ["review_read", "Check review viewed"],
  ["retention_rule_updated", "Evidence retention rule updated"],
  ["retention_run_completed", "Evidence retention run completed"],
  ["legal_hold_placed", "Legal hold placed"],
  ["legal_hold_released", "Legal hold released"],
  ["evidence_redacted", "Redacted copy created"],
  ["audit_export_restriction_updated", "Audit export restrictions updated"],
  ["audit_record_withdrawn", "Shared audit record withdrawn"],
  ["audit_record_access_denied", "Audit record access refused"],
  ["dsr_erasure_executed", "DSR erasure executed"],
  ["break_glass_sign_in", () => i18n.t("saml.recoveryEvent")],
  ["saml_settings_changed", () => i18n.t("saml.settingsEvent")],
  ["signed_in", "Signed in"],
  ["signed_out", "Signed out"],
  [exampleRoleSwitched, "Example role switched"],
  ["remediation_closed_without_proof", "Remediation closed without proof"],
  ["installation_identity_confirmed", "Installation identity confirmed"],
  ["restore_drill_recorded", "Restore drill recorded"],
  ["trust_center_document_published", "Trust Center document published"],
  ["trust_center_document_updated", "Trust Center document updated"],
  ["trust_center_document_withdrawn", "Trust Center document withdrawn"],
  ["trust_center_update_published", () => i18n.t("trust-updates:activityPublished")],
  ["trust_center_settings_updated", "Trust Center settings updated"],
  ["trust_center_access_approved", "Trust Center access request approved"],
  ["trust_center_access_declined", "Trust Center access request declined"],
  ["trust_center_access_revoked", "Trust Center access revoked"],
  ["trust_center_access_link_reissued", "Trust Center access link reissued"],
  ["connector_settings_saved", "Connector settings saved"],
  ["connector_turned_off", "Connector turned off"],
  ["connector_turned_on", "Connector turned on"],
  ["gdpr_profile_updated", "GDPR role updated"],
  ["program_profile_updated", "Company profile updated"],
  ["dsr_created", "Data subject request created"],
  ["dsr_updated", "Data subject request updated"],
  ["dsr_identity_updated", "Data subject request identity updated"],
  ["dsr_clock_paused", "Data subject request clock paused"],
  ["dsr_clock_resumed", "Data subject request clock resumed"],
  ["dsr_deadline_extended", "Data subject request deadline extended"],
  ["dsr_closed", "Data subject request closed"],
  ["dsr_anonymised", "Data subject request anonymised"],
  ["dsr_retention_run", "Data subject request retention run"],
  ["dsr_exported", "Data subject request register exported"],
  ["dsr_settings_updated", "Data subject request settings updated"],
  ["audit_dsr_read", "Data subject request viewed"],
  ["incident_created", "Incident created"],
  ["incident_updated", "Incident updated"],
  ["incident_state_changed", "Incident status changed"],
  ["incident_breach_updated", "Incident breach assessment updated"],
  ["incident_timeline_recorded", "Incident timeline entry recorded"],
  ["incident_closed", "Incident closed"],
  ["incident_engagement_pinned", "Incident pinned to an audit engagement"],
  ["incident_engagement_unpinned", "Incident removed from an audit engagement"],
  ["audit_incident_read", "Incident viewed"],
  ["change_record_created", "Change record created"],
  ["change_record_submitted", "Change record submitted for approval"],
  ["change_record_returned_to_draft", "Change record returned to draft"],
  ["change_record_approved", "Change record approved"],
  ["change_record_rejected", "Change record rejected"],
  ["change_record_implemented", "Change record implemented"],
  ["change_record_closed", "Change record closed"],
  ["change_record_imported", "Change records imported"],
  ["change_record_settings_updated", "Change management settings updated"],
  ["processing_activity_created", "Processing activity created"],
  ["processing_activity_revised", "Processing activity revised"],
  ["processing_activity_reviewed", "Processing activity reviewed"],
  ["processing_dpia_screened", "DPIA screening recorded"],
  ["processing_dpia_recorded", "DPIA assessment recorded"],
  ["processing_register_exported", "Processing activity register exported"],
  ["audit_processing_export_selected", "Processing register export shared with an audit engagement"],
  ["audit_processing_export_removed", "Processing register export removed from an audit engagement"],
  ["audit_processing_export_read", "Processing register export viewed"],
  ["vulnerability_created", "Vulnerability recorded"],
  ["vulnerability_updated", "Vulnerability updated"],
  ["vulnerability_fixed", "Vulnerability marked fixed"],
  ["vulnerability_reopened", "Vulnerability reopened"],
  ["vulnerability_acceptance_proposed", "Vulnerability acceptance proposed"],
  ["vulnerability_acceptance_approved", "Vulnerability acceptance approved"],
  ["vulnerability_acceptance_rejected", "Vulnerability acceptance rejected"],
  ["vulnerability_false_positive_proposed", "Vulnerability false positive proposed"],
  ["vulnerability_false_positive_confirmed", "Vulnerability false positive confirmed"],
  ["vulnerability_false_positive_rejected", "Vulnerability false positive rejected"],
  ["vulnerability_policy_updated", "Vulnerability policy updated"],
  ["vulnerability_imported", "Vulnerabilities imported"],
  ["vulnerability_reviewer_selected", "Vulnerability shared with an audit engagement"],
  ["vulnerability_reviewer_unselected", "Vulnerability removed from an audit engagement"],
  ["governance_cadence_updated", "Governance cadence updated"],
  ["internal_audit_created", "Internal audit created"],
  ["internal_audit_revised", "Internal audit revised"],
  ["internal_audit_finding_recorded", "Internal audit finding recorded"],
  ["audit_internal_audit_read", "Internal audit viewed"],
  ["management_review_created", "Management review created"],
  ["management_review_revised", "Management review revised"],
  ["management_review_completed", "Management review completed"],
  ["audit_management_review_read", "Management review viewed"],
  ["nonconformity_created", "Nonconformity created"],
  ["nonconformity_revised", "Nonconformity revised"],
  ["nonconformity_effectiveness_reviewed", "Nonconformity effectiveness reviewed"],
  ["audit_nonconformity_read", "Nonconformity viewed"],
]);

/** Every known `access_events.kind` value supported by the Activity screen and filter bar. */
export const ALL_ACTIVITY_EVENT_KINDS: ReadonlySet<string> = new Set(labels.keys());

/**
 * Read/"viewed" event kinds hidden by default (`reads=exclude`) and matched by `reads=include`/`only`.
 * Kept in parity with `apps/api/crates/views/src/workspace_activity/labels.rs::VIEWED_EVENT_KINDS`.
 */
export const VIEWED_EVENT_KIND_SET: ReadonlySet<string> = new Set([
  "api_token_records_read",
  "api_token_status_read",
  "ai_drafting_settings_read",
  "ai_assistant_read",
  "evidence_read",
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
  ["Check", "checkId", true],
  ["External finding", "externalFindingId", true],
  ["Audit engagement", "auditEngagementId", true],
  ["Audit item", "auditItemId", false],
  ["Control", "controlId", true],
  ["Revision", "controlRevision", false],
  ["Statement", "applicabilityStatementId", true],
  ["Scope entry", "scopeEntryId", true],
  ["Policy", "policyId", true],
  ["Revision", "policyRevision", false],
  ["Document", "documentId", true],
  ["Version", "documentVersion", false],
  ["Report file", "reportFileId", false],
  ["Incident", "incidentId", true],
  ["Change record", "changeRecordId", true],
  ["Vulnerability", "vulnerabilityId", true],
  ["Custom rule", "customRuleId", true],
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
  added: "Added to the roster",
  removed: "Removed from the roster",
  excluded: "Excluded from the checked population",
  returned: "Returned to the roster",
};

const apiTokenRefusalLabels: Record<ApiTokenRefusal, string> = {
  expired: "The token had expired",
  revoked: "The token had been revoked",
  out_of_scope: "The route is outside the token's scopes",
};

/** The ID of a pinned check revision: the check is named, and the revision fingerprint is not shown in the body. */
const REVISION_FINGERPRINT = /^sha256:[0-9a-f]{64}$/;

export function actionLabel(event: ActivityEvent): string {
  if (event.kind === exampleRoleSwitched && event.previousMemberId === null) {
    return "Signed in";
  }
  if (syncKinds.has(event.kind)) {
    const [type = "", id] = (event.syncRecord ?? "").split(" ");
    const label = eventKindLabel(event.kind);
    if (!["task", "action", "policy", "identity"].includes(type)) return label;
    return [label, [i18n.t(`taskSync.${type}`), id].filter(Boolean).join(" ")].join(" · ");
  }
  return eventKindLabel(event.kind);
}

export function eventKindLabel(kind: string): string {
  if (kind === "cookie_banner_published") return i18n.t("cookies.publicationEvent");
  const label = labels.get(kind);
  return typeof label === "function" ? label() : label ?? "Recorded activity";
}

/** "Access control policy, revision 3" */
export function withNumber(title: string, word: string, number: number | null): string {
  return number === null ? title : `${title}, ${word} ${number}`;
}

/** The person an event names: by name when the server sent one, else its member ID, which `people` reads as "Unknown member". */
export function eventPerson(person: ActivityEvent["member"], memberId: string) {
  return person ?? memberId;
}

export { SYSTEM_RETENTION_ACTOR, SYSTEM_RETENTION_ACTOR_LABEL };

/** Human-readable label for built-in non-member system actor IDs. */
export function systemActorLabel(id: string): string | null {
  if (id === "system") return "System";
  if (id === SYSTEM_RETENTION_ACTOR) return SYSTEM_RETENTION_ACTOR_LABEL;
  if (id === TRUST_CENTER_ACTOR) return trustCenterActor().displayName;
  return null;
}

/** Who performed the event: the operator who changed a membership, otherwise the recorded member. */
export function eventActor(event: ActivityEvent) {
  if (event.actorMemberId !== null) {
    if (event.actorMemberId === SYSTEM_RETENTION_ACTOR) {
      return { id: SYSTEM_RETENTION_ACTOR, displayName: SYSTEM_RETENTION_ACTOR_LABEL };
    }
    return eventPerson(event.actor, event.actorMemberId);
  }
  if (event.memberId === TRUST_CENTER_ACTOR) return trustCenterActor();
  if (event.memberId === SYSTEM_RETENTION_ACTOR) {
    return { id: SYSTEM_RETENTION_ACTOR, displayName: SYSTEM_RETENTION_ACTOR_LABEL };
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
  return state.state === "default" ? `${stateValueText(state)} (default)` : stateValueText(state);
}

/** The rule that let the member decide a check exception. */
export function exceptionDecisionRule({ decidedAs, singleOperator }: ExceptionDecisionDetail): string {
  if (singleOperator) return NO_INDEPENDENT_APPROVER;
  return decidedAs === "reviewer" ? "External reviewer" : "Independent approver";
}

/** The rule an approver's decision on a risk acceptance was made under. */
export function riskDecisionRule(kind: string, singleOperator: boolean): string {
  return kind === "risk_acceptance_approved" && singleOperator ? NO_INDEPENDENT_APPROVER : "Independent approver";
}

/** Formats a throttling window in plain words (`900` → `"15 minutes"`). */
export function formatThrottleWindow(seconds: number): string {
  if (seconds >= 3600 && seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return hours === 1 ? "1 hour" : `${hours} hours`;
  }
  if (seconds >= 60 && seconds % 60 === 0) {
    const minutes = seconds / 60;
    return minutes === 1 ? "1 minute" : `${minutes} minutes`;
  }
  return seconds === 1 ? "1 second" : `${seconds} seconds`;
}

/** One-line summary for `sign_in_throttled` naming attempts, window, and source (never an access code). */
export function signInThrottleSummary(event: ActivityEvent): string | null {
  if (event.kind !== "sign_in_throttled") return null;
  if (!event.signInThrottle) return "Repeated failed sign-in attempts throttled";
  const { scope, attempts, windowSeconds, source } = event.signInThrottle;
  const attemptText = attempts === 1 ? "1 failed attempt" : `${attempts} failed attempts`;
  const windowText = formatThrottleWindow(windowSeconds);
  if (source) {
    return scope === "member"
      ? `${attemptText} in ${windowText} (for this member, from ${source})`
      : `${attemptText} in ${windowText} from ${source}`;
  }
  return scope === "member"
    ? `${attemptText} in ${windowText} (for this member)`
    : `${attemptText} in ${windowText} (from one source)`;
}

/** One-line summary for `oidc_policy_invalidated`. */
export function oidcPolicySummary(event: ActivityEvent): string | null {
  if (event.kind !== "oidc_policy_invalidated") return null;
  return "Existing sign-in sessions and access codes ended";
}

export function restoreDrillSummary(event: ActivityEvent): string | null {
  if (!event.restoreDrill) return null;
  const outcome = event.restoreDrill.verifyRecoveryPassed ? "Recovery verified" : "Recovery check failed";
  return `${outcome} · ${event.restoreDrill.durationSeconds}s`;
}

export type NamedTarget = {
  label: string;
  value: string;
  supporting?: boolean;
  machine?: boolean;
  link?: ActivityRecordLink | null;
};

const trustCenterChangedFieldLabels = {
  title: "public title",
  summary: "public summary",
  version: "version",
} as const;

/** The records an event is about, by the title or name the server sent, paired with workspace links. */
export function namedTargets(event: ActivityEvent): NamedTarget[] {
  const named: NamedTarget[] = [];
  // A comment event names the record the comment is on; the comment's text stays with the record.
  if (event.recordComment !== null) {
    const noun = recordCommentNoun(event.recordComment.recordKind);
    named.push({
      label: noun.charAt(0).toUpperCase() + noun.slice(1),
      value: event.recordComment.recordTitle ?? `Removed ${noun}`,
      link: recordCommentLink(event.recordComment),
    });
  }
  if (event.auditEngagementId !== null && event.auditEngagementTitle !== null) {
    named.push({
      label: "Audit engagement",
      value: event.auditEngagementTitle,
      link: recordLinkFor("engagement", event.auditEngagementId, event),
    });
  }
  if (vendorReadEventLabels.has(event.kind) && event.vendorName !== null) {
    named.push({
      label: "Vendor",
      value: event.vendorName,
      link: recordLinkFor("vendor", event.auditItemId, event),
    });
  }
  if (event.kind === rosterDecisionKind && event.googleAdministrator !== null) {
    named.push({ label: "Administrator", value: event.googleAdministrator });
  }
  if (event.kind === rosterDecisionKind && event.googleRosterDecision !== null) {
    named.push({ label: "Decision", value: rosterDecisionLabels[event.googleRosterDecision], supporting: true });
  }
  if (event.kind === rosterDecisionKind && event.googleRosterReason !== null) {
    named.push({ label: "Reason", value: event.googleRosterReason, supporting: true });
  }
  // A pushed result's check carries its rule's title, so the rule names it once.
  if (event.checkTitle !== null && event.customRuleTitle === null) {
    named.push({
      label: "Check",
      value: event.checkTitle,
      link: recordLinkFor("check", event.checkId, event),
    });
  }
  if (event.externalFindingTitle !== null) {
    named.push({
      label: "External finding",
      value: event.externalFindingTitle,
      link: recordLinkFor("finding", event.externalFindingId, event),
    });
  }
  if (event.riskTitle !== null) {
    named.push({
      label: "Risk",
      value: event.riskTitle,
      link: recordLinkFor("risk", event.riskId, event),
    });
  }
  if (event.incidentTitle !== null) {
    named.push({
      label: "Incident",
      value: event.incidentTitle,
      link: recordLinkFor("incident", event.incidentId, event),
    });
  }
  if (event.changeRecordTitle !== null) {
    named.push({
      label: "Change record",
      value: event.changeRecordTitle,
      link: recordLinkFor("change", event.changeRecordId, event),
    });
  }
  if (event.vulnerabilityTitle !== null) {
    named.push({
      label: "Vulnerability",
      value: event.vulnerabilityTitle,
      link: recordLinkFor("vulnerability", event.vulnerabilityId, event),
    });
  }
  if (event.dsrRef !== null) {
    named.push({
      label: "Data subject request",
      value: event.dsrRef,
      link: recordLinkFor("dsr", event.auditItemId, event),
    });
  }
  if (event.internalAuditTitle !== null) {
    named.push({
      label: "Internal audit",
      value: event.internalAuditTitle,
      link: recordLinkFor("internal_audit", event.auditItemId, event),
    });
  }
  if (event.managementReviewTitle !== null) {
    named.push({
      label: "Management review",
      value: event.managementReviewTitle,
      link: recordLinkFor("management_review", event.auditItemId, event),
    });
  }
  if (event.nonconformityTitle !== null) {
    named.push({
      label: "Nonconformity",
      value: event.nonconformityTitle,
      link: recordLinkFor("nonconformity", event.auditItemId, event),
    });
  }
  if (event.evidenceRequestPrompt !== null) named.push({ label: "Evidence request", value: event.evidenceRequestPrompt });
  if (event.controlTitle !== null) {
    named.push({
      label: "Control",
      value: withNumber(event.controlTitle, "revision", event.controlRevision),
      link: recordLinkFor("control", event.controlId, event),
    });
  }
  if (event.policyTitle !== null) {
    named.push({
      label: "Policy",
      value: withNumber(event.policyTitle, "revision", event.policyRevision),
      link: recordLinkFor("policy", event.policyId, event),
    });
  }
  if (event.documentTitle !== null) {
    named.push({
      label: "Document",
      value: withNumber(event.documentTitle, "version", event.documentVersion),
      link: recordLinkFor("document", event.documentId, event),
    });
  } else if (event.kind.startsWith("trust_center_")) {
    named.push({
      label: "Trust Center",
      value: "Trust Center",
      link: recordLinkFor("trust_center", null, event),
    });
  }
  if (event.trustCenterDocumentUpdate !== null) {
    const { changedFields, previousDocumentVersion } = event.trustCenterDocumentUpdate;
    const changed = changedFields.map((field) => trustCenterChangedFieldLabels[field]).join(", ");
    named.push({
      label: "Updated",
      value: previousDocumentVersion !== null
        ? `${changed} (from version ${previousDocumentVersion})`
        : changed,
      supporting: true,
    });
  }
  if (event.statementTitle !== null) {
    named.push({
      label: "Statement",
      value: event.statementTitle,
      link: recordLinkFor("statement", event.applicabilityStatementId, event),
    });
  }
  if (event.scopeEntryName !== null) {
    named.push({
      label: "Scope entry",
      value: event.scopeEntryName,
      link: recordLinkFor("scope_entry", event.scopeEntryId, event),
    });
  }
  if (event.customRuleTitle !== null) {
    named.push({
      label: "Custom rule",
      value: event.customRuleTitle,
      link: recordLinkFor("custom_rule", event.customRuleId, event),
    });
  }
  if (event.iso27001SoaTitle !== null) named.push({ label: "ISO 27001 SoA", value: event.iso27001SoaTitle });
  if (event.riskSnapshotTitle !== null) named.push({ label: "Risk snapshot", value: event.riskSnapshotTitle });
  if (event.riskTreatmentItemTitle !== null) {
    named.push({ label: "Treatment plan item", value: event.riskTreatmentItemTitle });
  }
  if (event.ismsObjectiveTitle !== null) named.push({ label: "ISMS objective", value: event.ismsObjectiveTitle });
  if (event.apiTokenName !== null) {
    named.push({
      label: "API token",
      value: event.apiTokenName,
      supporting: named.length > 0,
      link: recordLinkFor("api_token", null, event),
    });
  }
  if (event.apiTokenRefusal !== null) {
    named.push({ label: "Reason", value: apiTokenRefusalLabels[event.apiTokenRefusal], supporting: true });
  }
  if (event.aiAssistantTool !== null) {
    named.push({ label: "Tool", value: event.aiAssistantTool, supporting: true });
  }
  if (event.lifecycleEvent !== null) {
    named.push(...lifecycleTargets(event));
  }
  return named;
}

const DENIAL_REASON_LABELS: Record<string, string> = {
  withdrawn: "Record was withdrawn from the engagement",
  unredacted_export_restricted: "Engagement is restricted to redacted copies",
};

const LIFECYCLE_TARGET_KIND_LABELS: Record<string, string> = {
  document_version: "Document version",
  check_receipt: "Check receipt",
  external_report: "External report",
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
  if (targetKind === "check_receipt" && event.checkTitle) return event.checkTitle;
  if (targetKind === "document_version" && event.documentTitle) {
    return withNumber(event.documentTitle, "version", event.documentVersion);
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
      label: "Evidence class",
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
    const days = metadata.retentionDays;
    supporting.push({
      label: "Retention period",
      value: isPositiveSafeInteger(days) ? formatRetentionDays(days) : "Not set",
      supporting: true,
    });
  } else if (event.kind === "retention_run_completed") {
    const deleted = isNonNegativeSafeInteger(metadata.deletedCount) ? metadata.deletedCount : null;
    const held = isNonNegativeSafeInteger(metadata.heldCount) ? metadata.heldCount : null;
    if (deleted !== null && held !== null) {
      supporting.push({
        label: "Result",
        value: `${deleted.toLocaleString()} deleted to tombstones, ${held.toLocaleString()} held`,
        supporting: true,
      });
    }
  } else if (event.kind === "legal_hold_placed" || event.kind === "legal_hold_released") {
    const holdTitle = nonEmptyMetadataText(metadata, "title");
    if (holdTitle) {
      primary.push({ label: "Hold", value: holdTitle });
    }
    const recordTitle = nonEmptyMetadataText(metadata, "recordTitle");
    const recordId = nonEmptyMetadataText(metadata, "recordId");
    if (recordTitle) {
      supporting.push({ label: "Record", value: recordTitle, supporting: true });
    } else if (recordId) {
      supporting.push({ label: "Record", value: recordId, supporting: true, machine: true });
    } else if (metadata.scope === "class") {
      supporting.push({ label: "Scope", value: "Entire evidence class", supporting: true });
    }
  } else if (event.kind === "evidence_redacted") {
    if (detail.targetRef) {
      const kindLabel = (detail.targetKind && LIFECYCLE_TARGET_KIND_LABELS[detail.targetKind]) ?? "Record";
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
        supporting.push({ label: "Redacted fields", value: fields.join(", "), supporting: true });
      }
    }
  } else if (event.kind === "audit_export_restriction_updated") {
    if (Array.isArray(metadata.restrictedExportClasses)) {
      const classes = metadata.restrictedExportClasses
        .filter((entry): entry is string => typeof entry === "string")
        .map((entry) => (isRestrictedExportClass(entry) ? restrictedExportClassLabel(entry) : entry));
      supporting.push({
        label: "Restricted exports",
        value: classes.length > 0 ? classes.join(", ") : "None",
        supporting: true,
      });
    }
  } else if (event.kind === "audit_record_withdrawn" || event.kind === "audit_record_access_denied") {
    if (detail.targetRef) {
      const kindLabel = (detail.targetKind && LIFECYCLE_TARGET_KIND_LABELS[detail.targetKind]) ?? "Record";
      const humanTitle = lifecycleHumanTitle(event, metadata, detail.targetKind);
      primary.push(
        humanTitle
          ? { label: kindLabel, value: humanTitle }
          : { label: kindLabel, value: detail.targetRef, machine: true },
      );
    }
  } else if (event.kind === "dsr_erasure_executed") {
    if (detail.targetRef) {
      primary.push({ label: "DSR", value: `#${detail.targetRef}` });
    }
    const tombstoned = isNonNegativeSafeInteger(metadata.tombstonedCount) ? metadata.tombstonedCount : null;
    const retained = isNonNegativeSafeInteger(metadata.retainedCount) ? metadata.retainedCount : null;
    if (tombstoned !== null && retained !== null) {
      supporting.push({
        label: "Result",
        value: `${tombstoned.toLocaleString()} deleted to tombstones, ${retained.toLocaleString()} retained with legal basis`,
        supporting: true,
      });
    }
  }

  if (detail.reason) {
    const formattedReason = event.kind === "audit_record_access_denied"
      ? (DENIAL_REASON_LABELS[detail.reason] ?? detail.reason)
      : detail.reason;
    supporting.push({ label: "Reason", value: formattedReason, supporting: true });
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
    || event.ismsObjectiveTitle !== null;
  return targets.flatMap(([label, field, isPrimaryRecord]): IdTarget[] => {
    const value = event[field];
    if (value === null || named.has(field)) return [];
    if (field === "auditItemId") {
      if (auditItemNamed) return [];
      if (event.kind === "audit_policy_roster_read" && event.policyTitle !== null) return [];
      if (event.kind === "audit_incident_read" && event.incidentId !== null) return [];
      if (changeRecordEvents.has(event.kind)) return [];
      if (reviewerEventKinds.has(event.kind)) return [];
      if (event.kind === rosterDecisionKind) return [];
      if (event.kind === oktaRosterDecisionKind) return [];
      if (event.kind === entraRosterDecisionKind) return [];
      if (checkExceptionEventLabels.has(event.kind)) return [];
      if (REVISION_FINGERPRINT.test(String(value))) return [];
      if (vendorReadEventLabels.has(event.kind)) {
        return [{ field, label: "Vendor", value: String(value), missingRecord: true }];
      }
      if (isDsrEventKind(event.kind)) {
        return [{ field, label: "Data subject request", value: String(value), missingRecord: true }];
      }
      if (isInternalAuditEventKind(event.kind)) {
        return [{ field, label: "Internal audit", value: String(value), missingRecord: true }];
      }
      if (isManagementReviewEventKind(event.kind)) {
        return [{ field, label: "Management review", value: String(value), missingRecord: true }];
      }
      if (isNonconformityEventKind(event.kind)) {
        return [{ field, label: "Nonconformity", value: String(value), missingRecord: true }];
      }
      if (isProcessingEventKind(event.kind)) return [];
    }
    return [{ field, label, value: String(value), missingRecord: isPrimaryRecord }];
  });
}
