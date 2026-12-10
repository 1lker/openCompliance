import {
  processingActivityRecordHref,
  viewPaths,
  vulnerabilityRecordHref,
  workspaceHref,
} from "../routes/paths";
import { activityRecordTypeSingular, type ActivityRecordType } from "./filters";
import type { ActivityEvent } from "./transport";
import { vendorReadEventLabels } from "./vendorEventLabels";

export type ActivityRecordLink = {
  href: string;
  recordType: ActivityRecordType;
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
  "prowler_",
  "crowdstrike_falcon_",
  "microsoft_defender_endpoint_",
  "datadog_",
  "knowbe4_",
  "onepassword_",
  "pagerduty_",
  "jira_",
  "linear_",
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

const PROCESSING_ACTIVITY_EVENT_KINDS: ReadonlySet<string> = new Set([
  "processing_activity_created",
  "processing_activity_revised",
  "processing_activity_reviewed",
  "processing_dpia_screened",
  "processing_dpia_recorded",
]);

export function isChangeEventKind(kind: string): boolean {
  return kind.startsWith("change_record_") || kind === "api_token_change_recorded";
}

export function isProcessingActivityEventKind(kind: string): boolean {
  return PROCESSING_ACTIVITY_EVENT_KINDS.has(kind);
}

export function isProcessingExportEventKind(kind: string): boolean {
  return kind === "processing_register_exported" || kind.startsWith("audit_processing_export_");
}

export function isProcessingEventKind(kind: string): boolean {
  return kind.startsWith("processing_") || kind.startsWith("audit_processing_export_");
}

function isConnectorEvent(event: ActivityEvent): boolean {
  return event.githubRepositoryName !== null
    || CONNECTOR_KIND_PREFIXES.some((prefix) => event.kind.startsWith(prefix));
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
      return { href: workspaceHref("policies"), recordType, recordId };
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
      return { href: workspaceHref("changes"), recordType, recordId: null };
    case "processing":
      return recordId
        ? { href: processingActivityRecordHref(recordId), recordType, recordId }
        : { href: workspaceHref("processing-activities"), recordType, recordId: null };
    case "connector":
      return { href: workspaceHref("connectors"), recordType, recordId: null };
    case "member":
      return { href: workspaceHref("members"), recordType, recordId };
    case "restore_drill":
      return null;
  }
}

/**
 * Primary filterable `(recordType, recordId)` target for an event, used by "Filter by this ...".
 * Specific viewed/target records always take precedence over `auditEngagementId` so engagement-scoped
 * reads filter by the viewed record while the peek offers an additional engagement filter action.
 */
export function primaryRecordFilterTarget(
  event: ActivityEvent,
): { recordType: ActivityRecordType; recordId: string | null; label: string } | null {
  if (event.controlId !== null) {
    return {
      recordType: "control",
      recordId: event.controlId,
      label: event.controlTitle ?? `Control ${event.controlId}`,
    };
  }
  if (event.policyId !== null) {
    return {
      recordType: "policy",
      recordId: event.policyId,
      label: event.policyTitle ?? `Policy ${event.policyId}`,
    };
  }
  if (event.documentId !== null) {
    return {
      recordType: "document",
      recordId: event.documentId,
      label: event.documentTitle ?? `Document ${event.documentId}`,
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
      label: event.checkTitle ?? `Check ${event.checkId}`,
    };
  }
  if (event.externalFindingId !== null) {
    return {
      recordType: "finding",
      recordId: event.externalFindingId,
      label: event.externalFindingTitle ?? `External finding ${event.externalFindingId}`,
    };
  }
  if (event.applicabilityStatementId !== null) {
    return {
      recordType: "statement",
      recordId: event.applicabilityStatementId,
      label: event.statementTitle ?? `Statement ${event.applicabilityStatementId}`,
    };
  }
  if (event.scopeEntryId !== null) {
    return {
      recordType: "scope_entry",
      recordId: event.scopeEntryId,
      label: event.scopeEntryName ?? `Scope entry ${event.scopeEntryId}`,
    };
  }
  if (event.riskId !== null) {
    return {
      recordType: "risk",
      recordId: event.riskId,
      label: event.riskTitle ?? `Risk ${event.riskId}`,
    };
  }
  if (event.incidentId !== null) {
    return {
      recordType: "incident",
      recordId: event.incidentId,
      label: event.incidentTitle ?? `Incident ${event.incidentId}`,
    };
  }
  if (event.vulnerabilityId !== null) {
    return {
      recordType: "vulnerability",
      recordId: event.vulnerabilityId,
      label: event.vulnerabilityTitle ?? `Vulnerability ${event.vulnerabilityId}`,
    };
  }
  if ((event.vendorName !== null || vendorReadEventLabels.has(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "vendor",
      recordId: event.auditItemId,
      label: event.vendorName ?? `Vendor ${event.auditItemId}`,
    };
  }
  if ((event.dsrRef !== null || isDsrEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "dsr",
      recordId: event.auditItemId,
      label: event.dsrRef ?? `Data subject request ${event.auditItemId}`,
    };
  }
  if ((event.internalAuditTitle !== null || isInternalAuditEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "internal_audit",
      recordId: event.auditItemId,
      label: event.internalAuditTitle ?? `Internal audit ${event.auditItemId}`,
    };
  }
  if ((event.managementReviewTitle !== null || isManagementReviewEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "management_review",
      recordId: event.auditItemId,
      label: event.managementReviewTitle ?? `Management review ${event.auditItemId}`,
    };
  }
  if ((event.nonconformityTitle !== null || isNonconformityEventKind(event.kind)) && event.auditItemId !== null) {
    return {
      recordType: "nonconformity",
      recordId: event.auditItemId,
      label: event.nonconformityTitle ?? `Nonconformity ${event.auditItemId}`,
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
      label: event.testTitle ?? event.testRuleId,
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
      label: `Restore drill ${event.restoreDrill.id}`,
    };
  }
  if (event.kind.startsWith("trust_center_")) {
    return { recordType: "trust_center", recordId: null, label: "Trust Center" };
  }
  if (event.auditEngagementId !== null) {
    return {
      recordType: "engagement",
      recordId: event.auditEngagementId,
      label: event.auditEngagementTitle ?? `Audit engagement ${event.auditEngagementId}`,
    };
  }
  if (isChangeEventKind(event.kind)) {
    return { recordType: "change", recordId: null, label: "Change record" };
  }
  if (isProcessingEventKind(event.kind)) {
    return { recordType: "processing", recordId: null, label: "Processing activity" };
  }
  if (isConnectorEvent(event)) {
    return { recordType: "connector", recordId: null, label: event.githubRepositoryName ?? "Connector" };
  }
  return null;
}

function openLinkFor(
  recordType: ActivityRecordType,
  recordId: string | null,
  label = `Open ${activityRecordTypeSingular(recordType)}`,
): ActivityRecordOpenLink | null {
  const link = recordLinkFor(recordType, recordId);
  return link ? { href: link.href, label } : null;
}

/**
 * Resolves the primary footer link for `ActivityEventPeek` across every linked record type.
 * Returns `null` when the target record has been deleted (title is `null`) or has no workspace route.
 */
export function primaryRecordOpenLink(event: ActivityEvent): ActivityRecordOpenLink | null {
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
    return openLinkFor("dsr", null, "Open data subject requests");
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
  if (event.testRuleId !== null) {
    return event.testTitle !== null ? openLinkFor("test", event.testRuleId) : null;
  }
  if (event.apiTokenName !== null) {
    return openLinkFor("api_token", null, "Open API tokens");
  }
  if (event.kind.startsWith("trust_center_")) {
    return openLinkFor("trust_center", null, "Open Trust Center");
  }
  if (event.auditEngagementId !== null) {
    return event.auditEngagementTitle !== null ? openLinkFor("engagement", event.auditEngagementId) : null;
  }
  if (isChangeEventKind(event.kind)) {
    return openLinkFor("change", null, "Open change records");
  }
  if (isProcessingEventKind(event.kind)) {
    if (isProcessingActivityEventKind(event.kind) && event.auditItemId !== null) {
      return openLinkFor("processing", event.auditItemId);
    }
    return openLinkFor("processing", null, "Open processing activities");
  }
  if (isConnectorEvent(event)) {
    return openLinkFor("connector", null, "Open connectors");
  }
  return null;
}
