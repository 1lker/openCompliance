import type { Nonconformity, NonconformitySourceKind, NonconformityStatus, Severity } from "./types";

/**
 * PREVIEW FIXTURE (catalog 16, Board view). The example workspace holds one corrective action, so the board preview
 * adds these made-up records beside the real ones to show every column filled. They are never sent anywhere, never
 * saved, and only the Board view of Corrective actions draws them. Delete this file when the board is built for real.
 */
function fixture(
  id: string,
  title: string,
  status: NonconformityStatus,
  severity: Severity,
  sourceKind: NonconformitySourceKind,
  owner: string,
  dueOn: string,
  overdue = false,
): Nonconformity {
  const person = { id: `preview-${owner.toLowerCase().replace(/\s+/g, "-")}`, displayName: owner };
  return {
    id,
    revision: 1,
    remediationTaskId: null,
    sourceKind,
    title,
    description: "",
    correction: null,
    rootCause: null,
    correctiveAction: null,
    severity,
    ownerMemberId: person.id,
    owner: person,
    discoveredOn: "2026-11-20",
    defaultDueOn: dueOn,
    dueOn,
    dueReason: null,
    overdue,
    status,
    controlId: null,
    controlTitle: null,
    internalAuditId: null,
    internalAuditFindingId: null,
    auditEngagementId: null,
    auditFeedbackId: null,
    checkId: null,
    managementReviewId: null,
    createdByMemberId: person.id,
    createdBy: person,
    createdAt: "2026-11-20T09:00:00Z",
    revisedByMemberId: person.id,
    revisedBy: person,
    revisedAt: "2026-12-01T09:00:00Z",
    effectivenessReviewsCount: status === "closed" ? 1 : 0,
  };
}

export const PREVIEW_CORRECTIVE_ACTIONS: readonly Nonconformity[] = [
  fixture("9001", "Rotate the shared deploy key on the build server", "open", "critical", "failed_check", "Priya Shah", "2026-12-10", true),
  fixture("9002", "Record supplier security reviews before renewal", "open", "medium", "internal_audit", "Daniel Okafor", "2027-01-15"),
  fixture("9003", "Add MFA to the break-glass admin account", "action_completed", "high", "incident", "Priya Shah", "2026-12-20"),
  fixture("9004", "Document the backup restore test", "action_completed", "low", "external_audit", "Mia Chen", "2027-01-08"),
  fixture("9005", "Remove leavers from the finance SaaS within a day", "closed", "high", "review", "Daniel Okafor", "2026-11-30"),
];
