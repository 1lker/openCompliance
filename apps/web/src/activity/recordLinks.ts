import { viewPaths, vulnerabilityRecordHref, workspaceHref } from "../routes/paths";
import type { ActivityRecordType } from "./filters";
import type { ActivityEvent } from "./transport";

export type ActivityRecordLink = {
  href: string;
  recordType: ActivityRecordType;
  recordId: string | null;
};

/**
 * Resolves the workspace URL for a target record named in an Activity event.
 * Returns `null` when no workspace route exists for that record.
 */
export function recordLinkFor(
  recordType: ActivityRecordType,
  recordId: string | null,
  event?: ActivityEvent,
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
    case "governance": {
      if (!recordId || !event) return { href: workspaceHref("internal-audits"), recordType, recordId };
      if (event.internalAuditTitle !== null || event.kind.includes("internal_audit")) {
        return {
          href: workspaceHref("internal-audits", { section: "audits", audit: recordId }),
          recordType,
          recordId,
        };
      }
      if (event.managementReviewTitle !== null || event.kind.includes("management_review")) {
        return {
          href: workspaceHref("internal-audits", { section: "reviews", review: recordId }),
          recordType,
          recordId,
        };
      }
      if (event.nonconformityTitle !== null || event.kind.includes("nonconformity")) {
        return {
          href: workspaceHref("internal-audits", { section: "nonconformities", nonconformity: recordId }),
          recordType,
          recordId,
        };
      }
      return { href: workspaceHref("internal-audits"), recordType, recordId };
    }
    case "trust_center":
      return { href: workspaceHref("trust-center"), recordType, recordId };
    case "api_token":
      return { href: workspaceHref("api-tokens"), recordType, recordId };
    case "custom_rule":
      return { href: workspaceHref("tests"), recordType, recordId };
    case "test":
      return recordId
        ? { href: workspaceHref("tests", { rule: recordId }), recordType, recordId }
        : { href: workspaceHref("tests"), recordType, recordId: null };
    case "change":
      return { href: workspaceHref("changes"), recordType, recordId: null };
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

/** Primary filterable `(recordType, recordId)` target for an event, used by "Filter by this record". */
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
  if (event.auditEngagementId !== null) {
    return {
      recordType: "engagement",
      recordId: event.auditEngagementId,
      label: event.auditEngagementTitle ?? `Audit engagement ${event.auditEngagementId}`,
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
  if (event.vendorName !== null && event.auditItemId !== null) {
    return { recordType: "vendor", recordId: event.auditItemId, label: event.vendorName };
  }
  if (event.dsrRef !== null && event.auditItemId !== null) {
    return { recordType: "dsr", recordId: event.auditItemId, label: event.dsrRef };
  }
  if ((event.internalAuditTitle !== null || event.managementReviewTitle !== null || event.nonconformityTitle !== null) && event.auditItemId !== null) {
    return {
      recordType: "governance",
      recordId: event.auditItemId,
      label: event.internalAuditTitle ?? event.managementReviewTitle ?? event.nonconformityTitle ?? event.auditItemId,
    };
  }
  if (event.kind.startsWith("trust_center_")) {
    return { recordType: "trust_center", recordId: null, label: "Trust Center" };
  }
  return null;
}
