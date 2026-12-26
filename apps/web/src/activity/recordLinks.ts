import { translate } from "../i18n/activity-tokens";
import { testTitle } from "../i18n/testTitles";
import { recordCommentsHref } from "../comments/links";
import type { RecordKind } from "./transport";
import { policyRecordHref } from "../policies/policyRoute";
import { processingActivityRecordHref, viewPaths, vulnerabilityRecordHref, workspaceHref } from "../routes/paths";
import { activityRecordTypeSingular, type ActivityRecordType } from "./filters";
import type { ActivityEvent, ActivityRecordCommentDetail } from "./transport";
import { vendorReadEventLabels } from "./vendorEventLabels";

/** A new hire can be opened from an event, but Activity has no record filter for one. */
export type LinkedRecordType = ActivityRecordType | "new_hire";

/** A record that no activity filter covers: the page it opens on, and no record identity. */
export type ActivityPageLink = { href: string; recordType?: undefined; recordId?: undefined };

export type ActivityRecordLink = {
  href: string;
  recordType: LinkedRecordType;
  recordId: string | null;
};

export type ActivityRecordOpenLink = {
  href: string;
  label: string;
};

const CONNECTOR_KIND_PREFIXES = [
  "connector_",
  "github_",
  "google_",
  "aws_",
  "azure_",
  "entra_",
  "okta_",
  "rippling_",
  "bamboohr_",
  "deel_",
  "jumpcloud_",
  "supabase_",
  "vercel_",
  "cloudflare_",
  "netlify_",
  "heroku_",
  "render_",
  "digitalocean_",
  "mongodb_atlas_",
  "intune_",
  "jamf_pro_",
  "kandji_",
  "bitbucket_",
  "gitlab_",
  "email_domain_",
  "website_",
  "prowler_",
  "crowdstrike_falcon_",
  "microsoft_defender_endpoint_",
  "datadog_",
  "knowbe4_",
  "onepassword_",
  "pagerduty_",
  "jira_",
  "linear_",
  "snyk_",
  "sophos_central_",
  "fleet_",
  "personio_",
  "hibob_",
  "auth0_",
  "tailscale_",
  "sentinelone_",
  "oci_",
  "anthropic_",
  "openai_",
  "clerk_",
  "doppler_",
  "hetzner_",
  "terraform_",
  "kubernetes_",
  "sentry_",
  "posthog_",
  "notion_",
  "confluence_",
  "zendesk_",
  "snowflake_",
  "tenable_vm_",
  "qualys_vmdr_",
  "people_joins_",
] as const;

export function isDsrEventKind(kind: string): boolean {
  return kind.startsWith("dsr_") || kind === "audit_dsr_read";
}

export function isInternalAuditEventKind(kind: string): boolean {
  return kind.startsWith("internal_audit_") || kind === "audit_internal_audit_read";
}

export function isManagementReviewEventKind(kind: string): boolean {
  return kind.startsWith("management_review_") || kind === "audit_management_review_read";
}

export function isNonconformityEventKind(kind: string): boolean {
  return kind.startsWith("nonconformity_") || kind === "audit_nonconformity_read";
}

export function isChangeEventKind(kind: string): boolean {
  return kind.startsWith("change_record_") || kind === "api_token_change_recorded";
}

export function isProcessingEventKind(kind: string): boolean {
  return kind.startsWith("processing_") || kind.startsWith("audit_processing_export_");
}

function isConnectorEvent(event: ActivityEvent): boolean {
  return event.githubRepositoryName !== null
    || CONNECTOR_KIND_PREFIXES.some((prefix) => event.kind.startsWith(prefix));
}

/** What a record a comment is on is called in a sentence. */
export function recordCommentNoun(kind: RecordKind): string {
  return kind === "evidence_request" ? translate("requestNoun") : activityRecordTypeSingular(kind);
}

/** The record type an Activity filter names a commented record by; an evidence request goes by its control. */
function commentedRecordType(kind: RecordKind): ActivityRecordType {
  return kind === "evidence_request" ? "control" : kind;
}

/**
 * The comments of the record a comment event is about; none once the record no longer exists. An evidence request's
 * link names its control as the record, which is how Activity filters it.
 */
export function recordCommentLink(comment: ActivityRecordCommentDetail): ActivityRecordLink | null {
  if (comment.recordTitle === null) return null;
  const isRequest = comment.recordKind === "evidence_request";
  return {
    href: recordCommentsHref(comment.recordKind, comment.recordId, comment.controlId),
    recordType: commentedRecordType(comment.recordKind),
    recordId: isRequest ? comment.controlId : comment.recordId,
  };
}

/** The processing activity a change, a review or a DPIA event is about. */
export function processingActivityLink(event: ActivityEvent): ActivityRecordLink | null {
  return event.processingActivityName !== null && event.auditItemId !== null
    ? { href: processingActivityRecordHref(event.auditItemId), recordType: "processing", recordId: null }
    : null;
}

/** The obligation or AI system a governance event is about. */
export function governanceRecordHref(event: ActivityEvent): string | null {
  return event.governanceRecordTitle !== null && event.auditItemId !== null
    ? workspaceHref("governance", { record: event.auditItemId })
    : null;
}

/** A new hire's checklist. A person taken off the list has none to open there. */
export function newHireLink(event: ActivityEvent): ActivityRecordLink | null {
  return event.newHireName !== null && event.auditItemId !== null && event.kind !== "new_hire_dismissed"
    ? {
      href: workspaceHref("people", { tab: "new-hires", peek: event.auditItemId }),
      recordType: "new_hire",
      recordId: event.auditItemId,
    }
    : null;
}

/**
 * Resolves the workspace URL for a target record named in an Activity event.
 * Returns `null` when no workspace route exists for that record.
 */
export function recordLinkFor(
  recordType: ActivityRecordType,
  recordId: string | null,
  _event?: ActivityEvent,
): ActivityRecordLink | null {
  switch (recordType) {
    case "control":
      return recordId
        ? { href: `${viewPaths.controls}/${encodeURIComponent(recordId)}`, recordType, recordId }
        : null;
    case "policy":
      return recordId
        ? { href: policyRecordHref(recordId), recordType, recordId }
        : { href: workspaceHref("policies"), recordType, recordId: null };
    case "document":
      return recordId
        ? { href: workspaceHref("evidence", { section: "documents", document: recordId }), recordType, recordId }
        : null;
    case "check":
      return recordId
        ? { href: workspaceHref("evidence", { check: recordId }), recordType, recordId }
        : null;
    case "engagement":
      return recordId
        ? { href: workspaceHref("engagements", { engagement: recordId }), recordType, recordId }
        : null;
    case "finding":
      return recordId
        ? { href: workspaceHref("findings", { finding: recordId }), recordType, recordId }
        : null;
    case "statement":
      return recordId
        ? { href: workspaceHref("applicability-statements", { statement: recordId }), recordType, recordId }
        : null;
    case "scope_entry":
      return recordId
        ? { href: workspaceHref("program-scope", { entry: recordId }), recordType, recordId }
        : { href: workspaceHref("program-scope"), recordType, recordId: null };
    case "risk":
      return recordId
        ? { href: workspaceHref("risk-register", { risk: recordId }), recordType, recordId }
        : null;
    case "incident":
      return recordId
        ? { href: `${viewPaths.incidents}/${encodeURIComponent(recordId)}`, recordType, recordId }
        : null;
    case "vulnerability":
      return recordId
        ? { href: vulnerabilityRecordHref(recordId), recordType, recordId }
        : null;
    case "vendor":
      return recordId
        ? { href: workspaceHref("vendors", { vendor: recordId }), recordType, recordId }
        : null;
    case "dsr":
      return recordId
        ? { href: workspaceHref("data-subject-requests", { request: recordId }), recordType, recordId }
        : { href: workspaceHref("data-subject-requests"), recordType, recordId: null };
    case "internal_audit":
      return recordId
        ? { href: workspaceHref("internal-audits", { section: "audits", audit: recordId }), recordType, recordId }
        : { href: workspaceHref("internal-audits", { section: "audits" }), recordType, recordId: null };
    case "management_review":
      return recordId
        ? { href: workspaceHref("internal-audits", { section: "reviews", review: recordId }), recordType, recordId }
        : { href: workspaceHref("internal-audits", { section: "reviews" }), recordType, recordId: null };
    case "nonconformity":
      return recordId
        ? {
            href: workspaceHref("internal-audits", { section: "corrective-actions", nonconformity: recordId }),
            recordType,
            recordId,
          }
        : { href: workspaceHref("internal-audits", { section: "corrective-actions" }), recordType, recordId: null };
    case "trust_center":
      return { href: workspaceHref("trust-center"), recordType, recordId };
    case "api_token":
      return { href: workspaceHref("api-tokens"), recordType, recordId };
    case "custom_rule":
      return recordId
        ? { href: workspaceHref("tests", { custom: recordId }), recordType, recordId }
        : { href: workspaceHref("tests"), recordType, recordId: null };
    case "test":
      return recordId
        ? { href: workspaceHref("tests", { rule: recordId }), recordType, recordId }
        : { href: workspaceHref("tests"), recordType, recordId: null };
    case "change":
      return recordId
        ? { href: `${viewPaths.changes}/${encodeURIComponent(recordId)}`, recordType, recordId }
        : { href: workspaceHref("changes"), recordType, recordId: null };
    case "processing":
      return { href: workspaceHref("processing-activities"), recordType, recordId: null };
    case "connector":
      return { href: workspaceHref("connectors"), recordType, recordId: null };
    case "member":
      return { href: workspaceHref("members"), recordType, recordId };
    case "restore_drill":
      return null;
  }
}

/** The task an event names, in the panel over My work, which opens a completed task too. */
export function taskLink(event: ActivityEvent): ActivityPageLink | null {
  const id = /^task ([1-9]\d*)$/.exec(event.syncRecord ?? "")?.[1];
  return id ? { href: workspaceHref("my-work", { peek: `ad_hoc_task:${id}` }) } : null;
}

/**
 * Primary filterable `(recordType, recordId)` target for an event, used by "Filter by this ...".
 * Specific viewed/target records always take precedence over `auditEngagementId` so engagement-scoped
 * reads filter by the viewed record while the peek offers an additional engagement filter action.
 */
export function primaryRecordFilterTarget(
  event: ActivityEvent,
): { recordType: ActivityRecordType; recordId: string | null; label: string } | null {
  // The record type filters find a comment on the record itself; one on an evidence request is not filtered by it.
  if (event.recordComment !== null) {
    const { recordKind, recordId, recordTitle } = event.recordComment;
    if (recordKind === "evidence_request") return null;
    return { recordType: recordKind, recordId, label: recordTitle ?? recordId };
  }
  if (event.controlId !== null) {
    return {
      recordType: "control",
      recordId: event.controlId,
      label: event.controlTitle ?? translate("recordId", { record: translate("control"), id: event.controlId }),
    };
  }
  if (event.policyId !== null) {
    return {
      recordType: "policy",
      recordId: event.policyId,
      label: event.policyTitle ?? translate("recordId", { record: translate("policy"), id: event.policyId }),
    };
  }
  if (event.documentId !== null) {
    return {
      recordType: "document",
      recordId: event.documentId,
      label: event.documentTitle ?? translate("recordId", { record: translate("document"), id: event.documentId }),
    };
  }
  if (event.customRuleId !== null) {
    return {
      recordType: "custom_rule",
      recordId: event.customRuleId,
      label: event.customRuleTitle ?? event.customRuleId,
    };
  }
  if (event.checkId !== null) {
    return {
      recordType: "check",
      recordId: event.checkId,
      label: event.checkTitle ? testTitle(event.checkTitle) : translate("recordId", { record: translate("check"), id: event.checkId }),
    };
  }
  if (event.externalFindingId !== null) {
    return {
      recordType: "finding",
      recordId: event.externalFindingId,
      label: event.externalFindingTitle ?? translate("recordId", { record: translate("externalFinding"), id: event.externalFindingId }),
    };
  }
  if (event.applicabilityStatementId !== null) {
    return {
      recordType: "statement",
      recordId: event.applicabilityStatementId,
      label: event.statementTitle ?? translate("recordId", { record: translate("statement"), id: event.applicabilityStatementId }),
    };
  }
  if (event.scopeEntryId !== null) {
    return {
      recordType: "scope_entry",
      recordId: event.scopeEntryId,
      label: event.scopeEntryName ?? translate("recordId", { record: translate("scopeEntry"), id: event.scopeEntryId }),
    };
  }
  if (event.riskId !== null) {
    return {
      recordType: "risk",
      recordId: event.riskId,
      label: event.riskTitle ?? translate("recordId", { record: translate("risk"), id: event.riskId }),
    };
  }
  if (event.incidentId !== null) {
    return {
      recordType: "incident",
      recordId: event.incidentId,
      label: event.incidentTitle ?? translate("recordId", { record: translate("incident"), id: event.incidentId }),
    };
  }
  if (event.vulnerabilityId !== null) {
    return {
      recordType: "vulnerability",
      recordId: event.vulnerabilityId,
      label: event.vulnerabilityTitle ?? translate("recordId", { record: translate("vulnerability"), id: event.vulnerabilityId }),
    };
  }
  if ((event.vendorName !== null || vendorReadEventLabels.has(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "vendor",
      recordId: event.auditItemId,
      label: event.vendorName ?? translate("recordId", { record: translate("vendor"), id: event.auditItemId }),
    };
  }
  if ((event.dsrRef !== null || isDsrEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "dsr",
      recordId: event.auditItemId,
      label: event.dsrRef ?? translate("recordId", { record: translate("dataSubjectRequest"), id: event.auditItemId }),
    };
  }
  if ((event.internalAuditTitle !== null || isInternalAuditEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "internal_audit",
      recordId: event.auditItemId,
      label: event.internalAuditTitle ?? translate("recordId", { record: translate("internalAudit"), id: event.auditItemId }),
    };
  }
  if ((event.managementReviewTitle !== null || isManagementReviewEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "management_review",
      recordId: event.auditItemId,
      label: event.managementReviewTitle ?? translate("recordId", { record: translate("managementReview"), id: event.auditItemId }),
    };
  }
  if ((event.nonconformityTitle !== null || isNonconformityEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "nonconformity",
      recordId: event.auditItemId,
      label: event.nonconformityTitle ?? translate("recordId", { record: translate("nonconformity"), id: event.auditItemId }),
    };
  }
  if (event.customRuleTitle !== null) {
    return {
      recordType: "custom_rule",
      recordId: null,
      label: event.customRuleTitle,
    };
  }
  if (event.testRuleId !== null) {
    return {
      recordType: "test",
      recordId: event.testRuleId,
      label: event.testTitle ? testTitle(event.testTitle) : event.testRuleId,
    };
  }
  if (event.apiTokenName !== null) {
    return {
      recordType: "api_token",
      recordId: null,
      label: event.apiTokenName,
    };
  }
  if (event.restoreDrill !== null) {
    return {
      recordType: "restore_drill",
      recordId: event.restoreDrill.id,
      label: translate("recordId", { record: translate("restoreDrill"), id: event.restoreDrill.id }),
    };
  }
  if (event.kind.startsWith("trust_center_")) {
    return { recordType: "trust_center", recordId: null, label: translate("trustCenter") };
  }
  if (event.auditEngagementId !== null) {
    return {
      recordType: "engagement",
      recordId: event.auditEngagementId,
      label: event.auditEngagementTitle ?? translate("recordId", { record: translate("auditEngagement"), id: event.auditEngagementId }),
    };
  }
  if (isChangeEventKind(event.kind)) {
    return { recordType: "change", recordId: null, label: translate("changeRecord") };
  }
  if (isProcessingEventKind(event.kind)) {
    return { recordType: "processing", recordId: null, label: event.processingActivityName ?? translate("processingActivity") };
  }
  if (isConnectorEvent(event)) {
    return { recordType: "connector", recordId: null, label: event.githubRepositoryName ?? event.googleCloudResource ?? translate("connector") };
  }
  return null;
}

function openLinkFor(
  recordType: ActivityRecordType,
  recordId: string | null,
  label = translate("openRecord", { record: activityRecordTypeSingular(recordType) }),
): ActivityRecordOpenLink | null {
  const link = recordLinkFor(recordType, recordId);
  return link ? { href: link.href, label } : null;
}

/**
 * Resolves the primary footer link for `ActivityEventPeek` across every linked record type.
 * Returns `null` when the target record has been deleted (title is `null`) or has no workspace route.
 */
export function primaryRecordOpenLink(event: ActivityEvent): ActivityRecordOpenLink | null {
  if (event.recordComment !== null) {
    const link = recordCommentLink(event.recordComment);
    return link ? { href: link.href, label: translate("openComments") } : null;
  }
  if (event.controlId !== null) {
    return event.controlTitle !== null ? openLinkFor("control", event.controlId) : null;
  }
  if (event.policyId !== null) {
    return event.policyTitle !== null ? openLinkFor("policy", event.policyId) : null;
  }
  if (event.documentId !== null) {
    return event.documentTitle !== null ? openLinkFor("document", event.documentId) : null;
  }
  if (event.customRuleId !== null || event.customRuleTitle !== null) {
    return event.customRuleTitle !== null ? openLinkFor("custom_rule", event.customRuleId) : null;
  }
  if (event.checkId !== null) {
    return event.checkTitle !== null ? openLinkFor("check", event.checkId) : null;
  }
  if (event.externalFindingId !== null) {
    return event.externalFindingTitle !== null ? openLinkFor("finding", event.externalFindingId) : null;
  }
  if (event.applicabilityStatementId !== null) {
    return event.statementTitle !== null ? openLinkFor("statement", event.applicabilityStatementId) : null;
  }
  if (event.scopeEntryId !== null) {
    return event.scopeEntryName !== null ? openLinkFor("scope_entry", event.scopeEntryId) : null;
  }
  if (event.riskId !== null) {
    return event.riskTitle !== null ? openLinkFor("risk", event.riskId) : null;
  }
  if (event.incidentId !== null) {
    return event.incidentTitle !== null ? openLinkFor("incident", event.incidentId) : null;
  }
  if (event.vulnerabilityId !== null) {
    return event.vulnerabilityTitle !== null ? openLinkFor("vulnerability", event.vulnerabilityId) : null;
  }
  if (event.vendorName !== null || vendorReadEventLabels.has(event.kind)) {
    return event.vendorName !== null && event.auditItemId !== null
      ? openLinkFor("vendor", event.auditItemId)
      : null;
  }
  if (event.dsrRef !== null || isDsrEventKind(event.kind)) {
    if (event.auditItemId !== null) {
      return event.dsrRef !== null ? openLinkFor("dsr", event.auditItemId) : null;
    }
    return openLinkFor("dsr", null, translate("openDataSubjectRequests"));
  }
  if (event.internalAuditTitle !== null || isInternalAuditEventKind(event.kind)) {
    return event.internalAuditTitle !== null && event.auditItemId !== null
      ? openLinkFor("internal_audit", event.auditItemId)
      : null;
  }
  if (event.managementReviewTitle !== null || isManagementReviewEventKind(event.kind)) {
    return event.managementReviewTitle !== null && event.auditItemId !== null
      ? openLinkFor("management_review", event.auditItemId)
      : null;
  }
  if (event.nonconformityTitle !== null || isNonconformityEventKind(event.kind)) {
    return event.nonconformityTitle !== null && event.auditItemId !== null
      ? openLinkFor("nonconformity", event.auditItemId)
      : null;
  }
  if (event.newHireName !== null) {
    const link = newHireLink(event);
    return link === null ? null : { href: link.href, label: translate("openNewHire") };
  }
  const activityLink = processingActivityLink(event);
  if (activityLink !== null) {
    return { href: activityLink.href, label: translate("openProcessingActivity") };
  }
  const governanceHref = governanceRecordHref(event);
  if (governanceHref !== null) {
    return { href: governanceHref, label: translate("openGovernanceRecord") };
  }
  if (event.taskTitle !== null) {
    const link = taskLink(event);
    return link === null ? null : { href: link.href, label: translate("openTask") };
  }
  if (event.testRuleId !== null) {
    return event.testTitle !== null ? openLinkFor("test", event.testRuleId) : null;
  }
  if (event.apiTokenName !== null) {
    return openLinkFor("api_token", null, translate("openAPITokens"));
  }
  if (event.kind.startsWith("trust_center_")) {
    return openLinkFor("trust_center", null, translate("openTrustCenter"));
  }
  if (event.auditEngagementId !== null) {
    return event.auditEngagementTitle !== null ? openLinkFor("engagement", event.auditEngagementId) : null;
  }
  if (event.changeRecordId !== null && event.changeRecordTitle !== null) {
    return openLinkFor("change", event.changeRecordId);
  }
  if (isChangeEventKind(event.kind)) {
    return openLinkFor("change", null, translate("openChangeRecords"));
  }
  if (isProcessingEventKind(event.kind)) {
    return openLinkFor("processing", null, translate("openProcessingActivities"));
  }
  if (isConnectorEvent(event)) {
    return openLinkFor("connector", null, translate("openConnectors"));
  }
  return null;
}
