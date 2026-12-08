import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { stateValueText, type SettingState } from "../test-catalog/settings";
import { controlEventLabels } from "./controlEventLabels";
import {
  auditStatementRead,
  checkExceptionEventLabels,
  documentEventLabels,
  exampleRoleSwitched,
  policyEventLabels,
  reportFileDownloaded,
  reviewerEventKinds,
  riskAcceptanceEventLabels,
  statementExported,
  type ActivityEvent,
  type ApiTokenRefusal,
  type ExceptionDecisionDetail,
  type GoogleRosterDecisionRecord,
} from "./transport";
import { vendorReadEventLabels } from "./vendorEventLabels";

const labels = new Map([
  ...controlEventLabels,
  ...checkExceptionEventLabels,
  ...riskAcceptanceEventLabels,
  ...policyEventLabels,
  ...documentEventLabels,
  ...vendorReadEventLabels,
  ["access_issued", "Access granted"],
  ["access_revoked", "Access revoked"],
  ["api_token_created", "API token created"],
  ["api_token_revoked", "API token revoked"],
  ["api_token_refused", "API token refused"],
  ["api_token_status_read", "Status read with an API token"],
  ["test_setting_changed", "Test setting changed"],
  ["api_token_result_pushed", "Self-reported result pushed with an API token"],
  ["custom_rule_created", "Custom rule defined"],
  ["aws_schedule_configured", "AWS schedule updated"],
  ["azure_schedule_configured", "Azure schedule updated"],
  ["entra_schedule_configured", "Microsoft Entra ID schedule updated"],
  ["member_added", "Member added"],
  ["member_role_changed", "Member role changed"],
  [statementExported, "Statement exported"],
  [auditStatementRead, "Pinned statement viewed"],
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
  ["risk_snapshot_created", "Risk assessment snapshot frozen"],
  ["risk_snapshot_exported", "Risk assessment snapshot exported"],
  ["isms_objective_recorded", "ISMS objective recorded"],
  ["audit_iso27001_soa_selected", "ISO 27001 Statement of Applicability selected for audit"],
  ["audit_iso27001_soa_removed", "ISO 27001 Statement of Applicability removed from audit"],
  ["audit_iso27001_soa_read", "Selected ISO 27001 Statement of Applicability viewed"],
  ["audit_risk_snapshot_selected", "Risk assessment snapshot selected for audit"],
  ["audit_risk_snapshot_removed", "Risk assessment snapshot removed from audit"],
  ["audit_risk_snapshot_read", "Selected risk assessment snapshot viewed"],
  ["evidence_exported", "Evidence exported"],
  ["evidence_read", "Evidence viewed"],
  ["external_finding_created", "External finding created"],
  ["external_finding_read", "External finding viewed"],
  ["external_report_recorded", "External report recorded"],
  [reportFileDownloaded, "External report file downloaded"],
  ["email_domain_added", "Email domain added"],
  ["email_domain_removed", "Email domain removed"],
  ["email_domain_schedule_changed", "Email domain schedule updated"],
  ["github_evidence_captured", "GitHub evidence captured"],
  ["github_remediation_assigned", "GitHub remediation assigned"],
  ["github_remediation_verified", "GitHub remediation verified"],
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
  ["crowdstrike_falcon_collected", "CrowdStrike Falcon check run"],
  ["crowdstrike_falcon_schedule_configured", "CrowdStrike Falcon schedule updated"],
  ["microsoft_defender_endpoint_collected", "Microsoft Defender for Endpoint check run"],
  ["microsoft_defender_endpoint_schedule_configured", "Microsoft Defender for Endpoint schedule updated"],
  ["oidc_identity_linked", "Identity linked"],
  ["okta_collected", "Okta check run"],
  ["okta_roster_changed", "Okta roster decision recorded"],
  ["okta_schedule_configured", "Okta schedule updated"],
  ["prowler_framework_suggestion_decided", "Prowler framework suggestion decided"],
  ["prowler_import_settings_updated", "Prowler import settings updated"],
  ["prowler_scan_imported", "Prowler scan imported"],
  ["prowler_scan_source_downloaded", "Prowler scan source downloaded"],
  ["rippling_collected", "Rippling check run"],
  ["rippling_schedule_configured", "Rippling schedule updated"],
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
  ["signed_in", "Signed in"],
  ["signed_out", "Signed out"],
  [exampleRoleSwitched, "Example role switched"],
]);

const targets = [
  ["Check", "checkId"],
  ["External finding", "externalFindingId"],
  ["Audit engagement", "auditEngagementId"],
  ["Audit item", "auditItemId"],
  ["Control", "controlId"],
  ["Revision", "controlRevision"],
  ["Statement", "applicabilityStatementId"],
  ["Policy", "policyId"],
  ["Revision", "policyRevision"],
  ["Document", "documentId"],
  ["Version", "documentVersion"],
  ["Report file", "reportFileId"],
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
  return labels.get(event.kind) ?? "Recorded activity";
}

/** "Access control policy, revision 3" */
export function withNumber(title: string, word: string, number: number | null): string {
  return number === null ? title : `${title}, ${word} ${number}`;
}

/** The person an event names: by name when the server sent one, else its member ID, which `people` reads as "Unknown member". */
export function eventPerson(person: ActivityEvent["member"], memberId: string) {
  return person ?? memberId;
}

/** Who performed the event: the operator who changed a membership, otherwise the recorded member. */
export function eventActor(event: ActivityEvent) {
  return event.actorMemberId !== null
    ? eventPerson(event.actor, event.actorMemberId)
    : eventPerson(event.member, event.memberId);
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

export type NamedTarget = { label: string; value: string; supporting?: boolean };

/** The records an event is about, by the title or name the server sent. */
export function namedTargets(event: ActivityEvent): NamedTarget[] {
  const named: NamedTarget[] = [];
  if (event.auditEngagementId !== null && event.auditEngagementTitle !== null) {
    named.push({ label: "Audit engagement", value: event.auditEngagementTitle });
  }
  if (vendorReadEventLabels.has(event.kind) && event.vendorName !== null) {
    named.push({ label: "Vendor", value: event.vendorName });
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
  if (event.checkTitle !== null && event.customRuleTitle === null) named.push({ label: "Check", value: event.checkTitle });
  if (event.externalFindingTitle !== null) named.push({ label: "External finding", value: event.externalFindingTitle });
  if (event.riskTitle !== null) named.push({ label: "Risk", value: event.riskTitle });
  if (event.evidenceRequestPrompt !== null) named.push({ label: "Evidence request", value: event.evidenceRequestPrompt });
  if (event.controlTitle !== null) {
    named.push({ label: "Control", value: withNumber(event.controlTitle, "revision", event.controlRevision) });
  }
  if (event.policyTitle !== null) {
    named.push({ label: "Policy", value: withNumber(event.policyTitle, "revision", event.policyRevision) });
  }
  if (event.documentTitle !== null) {
    named.push({ label: "Document", value: withNumber(event.documentTitle, "version", event.documentVersion) });
  }
  if (event.statementTitle !== null) named.push({ label: "Statement", value: event.statementTitle });
  if (event.iso27001SoaTitle !== null) named.push({ label: "ISO 27001 SoA", value: event.iso27001SoaTitle });
  if (event.riskSnapshotTitle !== null) named.push({ label: "Risk snapshot", value: event.riskSnapshotTitle });
  if (event.riskTreatmentItemTitle !== null) {
    named.push({ label: "Treatment plan item", value: event.riskTreatmentItemTitle });
  }
  if (event.ismsObjectiveTitle !== null) named.push({ label: "ISMS objective", value: event.ismsObjectiveTitle });
  if (event.customRuleTitle !== null) named.push({ label: "Custom rule", value: event.customRuleTitle });
  if (event.apiTokenName !== null) {
    named.push({ label: "API token", value: event.apiTokenName, supporting: named.length > 0 });
  }
  if (event.apiTokenRefusal !== null) {
    named.push({ label: "Reason", value: apiTokenRefusalLabels[event.apiTokenRefusal], supporting: true });
  }
  return named;
}

/**
 * Targets the server could not name, still shown by ID; the revision and version numbers that
 * belong to a named control, policy or document are part of its name.
 */
export function idTargets(event: ActivityEvent) {
  const named = new Set<string>();
  if (event.auditEngagementTitle !== null) named.add("auditEngagementId");
  if (event.checkTitle !== null) named.add("checkId");
  if (event.externalFindingTitle !== null) named.add("externalFindingId");
  if (event.controlTitle !== null) { named.add("controlId"); named.add("controlRevision"); }
  if (event.policyTitle !== null) { named.add("policyId"); named.add("policyRevision"); }
  if (event.documentTitle !== null) { named.add("documentId"); named.add("documentVersion"); }
  if (event.statementTitle !== null) named.add("applicabilityStatementId");
  if (
    event.iso27001SoaTitle !== null
    || event.riskSnapshotTitle !== null
    || event.riskTreatmentItemTitle !== null
    || event.ismsObjectiveTitle !== null
  ) {
    named.add("auditItemId");
  }
  return targets.flatMap(([label, field]): Array<{ field: string; label: string; value: string }> => {
    const value = event[field];
    if (value === null || named.has(field)) return [];
    if (field === "auditItemId" && changeRecordEvents.has(event.kind)) return [];
    if (field === "auditItemId" && reviewerEventKinds.has(event.kind)) return [];
    if (field === "auditItemId" && vendorReadEventLabels.has(event.kind)) return [];
    if (field === "auditItemId" && event.kind === rosterDecisionKind) return [];
    if (field === "auditItemId" && checkExceptionEventLabels.has(event.kind)) return [];
    if (field === "auditItemId" && riskAcceptanceEventLabels.has(event.kind)) return [];
    if (field === "auditItemId" && REVISION_FINGERPRINT.test(String(value))) return [];
    return [{ field, label, value: String(value) }];
  });
}
