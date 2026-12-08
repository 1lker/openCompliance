import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import {
  evidenceClassLabel,
  formatRetentionDays,
  SYSTEM_RETENTION_ACTOR,
  SYSTEM_RETENTION_ACTOR_LABEL,
} from "../evidence-retention/types";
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
  ["retention_rule_updated", "Evidence retention rule updated"],
  ["retention_run_completed", "Evidence retention run completed"],
  ["legal_hold_placed", "Legal hold placed"],
  ["legal_hold_released", "Legal hold released"],
  ["evidence_redacted", "Redacted derivative created"],
  ["audit_export_restriction_updated", "Audit export restrictions updated"],
  ["audit_record_withdrawn", "Shared audit record withdrawn"],
  ["audit_record_access_denied", "Audit record access refused"],
  ["dsr_erasure_executed", "DSR erasure executed"],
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
  if (event.actorMemberId !== null) {
    return eventPerson(event.actor, event.actorMemberId);
  }
  if (event.memberId === SYSTEM_RETENTION_ACTOR) {
    return { id: SYSTEM_RETENTION_ACTOR, displayName: SYSTEM_RETENTION_ACTOR_LABEL };
  }
  return eventPerson(event.member, event.memberId);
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
  if (event.customRuleTitle !== null) named.push({ label: "Custom rule", value: event.customRuleTitle });
  if (event.apiTokenName !== null) {
    named.push({ label: "API token", value: event.apiTokenName, supporting: named.length > 0 });
  }
  if (event.apiTokenRefusal !== null) {
    named.push({ label: "Reason", value: apiTokenRefusalLabels[event.apiTokenRefusal], supporting: true });
  }
  if (event.lifecycleEvent !== null) {
    named.push(...lifecycleTargets(event));
  }
  return named;
}

const RESTRICTED_EXPORT_CLASS_LABELS: Record<string, string> = {
  document_versions: "Uploaded documents",
  check_receipts: "Connector check receipts",
};

const DENIAL_REASON_LABELS: Record<string, string> = {
  withdrawn: "Record was withdrawn from the engagement",
  unredacted_export_restricted: "Engagement is restricted to redacted derivatives",
};

const LIFECYCLE_TARGET_KIND_LABELS: Record<string, string> = {
  document_version: "Document version",
  check_receipt: "Check receipt",
  external_report: "External report",
};

function nonNegativeInt(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function lifecycleTargets(event: ActivityEvent): NamedTarget[] {
  const detail = event.lifecycleEvent;
  if (!detail) return [];
  const items: NamedTarget[] = [];
  const { metadata } = detail;

  if (detail.evidenceClass) {
    items.push({ label: "Evidence class", value: evidenceClassLabel(detail.evidenceClass) });
  }

  if (event.kind === "retention_rule_updated") {
    const days = metadata.retentionDays;
    items.push({
      label: "Retention period",
      value: typeof days === "number" && Number.isInteger(days) && days >= 1 ? formatRetentionDays(days) : "Not set",
      supporting: true,
    });
  } else if (event.kind === "retention_run_completed") {
    const deleted = nonNegativeInt(metadata.deletedCount);
    const held = nonNegativeInt(metadata.heldCount);
    if (deleted !== null && held !== null) {
      items.push({
        label: "Result",
        value: `${deleted.toLocaleString()} deleted to tombstones, ${held.toLocaleString()} held`,
        supporting: true,
      });
    }
  } else if (event.kind === "legal_hold_placed" || event.kind === "legal_hold_released") {
    if (typeof metadata.title === "string" && metadata.title.trim()) {
      items.push({ label: "Hold", value: metadata.title.trim() });
    }
    if (typeof metadata.recordId === "string" && metadata.recordId.trim()) {
      items.push({ label: "Record", value: metadata.recordId.trim(), supporting: true });
    } else if (metadata.scope === "class") {
      items.push({ label: "Scope", value: "Entire evidence class", supporting: true });
    }
  } else if (event.kind === "evidence_redacted") {
    if (detail.targetRef) {
      const kindLabel = (detail.targetKind && LIFECYCLE_TARGET_KIND_LABELS[detail.targetKind]) ?? "Record";
      items.push({ label: kindLabel, value: detail.targetRef });
    }
    if (Array.isArray(metadata.redactedFields)) {
      const fields = metadata.redactedFields.filter((f): f is string => typeof f === "string" && f.trim().length > 0);
      if (fields.length > 0) {
        items.push({ label: "Redacted fields", value: fields.join(", "), supporting: true });
      }
    }
  } else if (event.kind === "audit_export_restriction_updated") {
    if (Array.isArray(metadata.restrictedExportClasses)) {
      const classes = metadata.restrictedExportClasses
        .filter((entry): entry is string => typeof entry === "string")
        .map((entry) => RESTRICTED_EXPORT_CLASS_LABELS[entry] ?? entry);
      items.push({
        label: "Restricted exports",
        value: classes.length > 0 ? classes.join(", ") : "None",
        supporting: true,
      });
    }
  } else if (event.kind === "audit_record_withdrawn" || event.kind === "audit_record_access_denied") {
    if (detail.targetRef) {
      const kindLabel = (detail.targetKind && LIFECYCLE_TARGET_KIND_LABELS[detail.targetKind]) ?? "Record";
      items.push({ label: kindLabel, value: detail.targetRef });
    }
  } else if (event.kind === "dsr_erasure_executed") {
    if (detail.targetRef) {
      items.push({ label: "DSR", value: `#${detail.targetRef}` });
    }
    const tombstoned = nonNegativeInt(metadata.tombstonedCount);
    const retained = nonNegativeInt(metadata.retainedCount);
    if (tombstoned !== null && retained !== null) {
      items.push({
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
    items.push({ label: "Reason", value: formattedReason, supporting: true });
  }

  return items;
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
