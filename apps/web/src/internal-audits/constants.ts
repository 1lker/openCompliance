import { translate } from "../i18n/incidents-actions-registers";
import type {
  FindingGrade,
  InternalAuditStatus,
  ManagementReviewDecisionCategory,
  ManagementReviewInputKey,
  ManagementReviewInputStatus,
  ManagementReviewStatus,
  NonconformitySourceKind,
  NonconformityStatus,
  Severity,
} from "./types";

/** Shared field length and selection caps matching backend governance & control_register limits. */
export {
  EXTERNAL_CODE_MAX as GOVERNANCE_CLAUSE_REF_MAX,
  SELECTION_LIST_MAX as GOVERNANCE_MAX_SELECTIONS,
  TEXT_MAX as GOVERNANCE_TEXT_MAX,
  TITLE_MAX as GOVERNANCE_TITLE_MAX,
} from "../shared/limits";

export const AUDIT_STATUS_LABELS: Record<InternalAuditStatus, string> = {
  planned: "Planned",
  in_progress: "In progress",
  completed: "Completed",
};

export const FINDING_GRADE_LABELS: Record<FindingGrade, string> = {
  major_nonconformity: "Major nonconformity",
  minor_nonconformity: "Minor nonconformity",
  observation: "Observation",
  opportunity: "Opportunity for improvement",
};

export const REVIEW_STATUS_LABELS: Record<ManagementReviewStatus, string> = {
  draft: "Draft",
  completed: "Completed",
};

export const REVIEW_INPUT_STATUS_LABELS: Record<ManagementReviewInputStatus, string> = {
  pending: "Pending",
  addressed: "Addressed",
  not_applicable: "Not applicable",
};

export const NONCONFORMITY_STATUS_LABELS: Record<NonconformityStatus, string> = {
  get open() { return translate("open"); },
  get action_completed() { return translate("actionCompleted"); },
  get closed() { return translate("closed"); },
};

export const NONCONFORMITY_SOURCE_LABELS: Record<NonconformitySourceKind, string> = {
  get internal_audit() { return translate("internalAudit"); },
  get external_audit() { return translate("externalAudit"); },
  get incident() { return translate("incident"); },
  get failed_check() { return translate("failedCheck"); },
  get review() { return translate("managementReview"); },
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  get critical() { return translate("critical"); },
  get high() { return translate("high"); },
  get medium() { return translate("medium"); },
  get low() { return translate("low"); },
};

/** Product remediation defaults (FedRAMP POA&M days from remediation_tasks/constants.rs). */
export const REMEDIATION_DEFAULT_DAYS: Record<Severity, number> = {
  critical: 30,
  high: 30,
  medium: 90,
  low: 180,
};

/** Canonical 8 ISO/IEC 27001:2022 clause 9.3.2 governance review inputs (written in Open Compliance's own words). */
export const MANAGEMENT_REVIEW_INPUTS: readonly {
  key: ManagementReviewInputKey;
  order: number;
  topic: string;
  guidance: string;
}[] = [
  {
    key: "prior_actions",
    order: 1,
    topic: "Follow-up on actions from prior management reviews",
    guidance: "Open and closed decisions from previous management review minutes.",
  },
  {
    key: "context_and_scope_changes",
    order: 2,
    topic: "Changes in business context, scope, and interested-party expectations",
    guidance: "Program scope changes, new products or regions, contract shifts, and regulatory changes.",
  },
  {
    key: "performance_and_control_health",
    order: 3,
    topic: "Program performance, metrics, and control health",
    guidance: "Check pass and fail trends, overdue evidence requests, control reviews, policies, and remediation aging.",
  },
  {
    key: "incidents_and_exercises",
    order: 4,
    topic: "Security incidents, data breaches, requests, and exercise outcomes",
    guidance: "Incident summaries, breach reviews, data subject request deadlines, and recovery test outcomes.",
  },
  {
    key: "audit_results_and_nonconformities",
    order: 5,
    topic: "Internal and external audit results, nonconformities, and corrective actions",
    guidance: "Latest internal audit report, external audit exceptions, and corrective action closure status.",
  },
  {
    key: "risk_assessment_and_exceptions",
    order: 6,
    topic: "Risk assessment results, risk treatment plan, and active exceptions",
    guidance: "High risks, risk acceptances, Statement of Applicability updates, and active check exceptions.",
  },
  {
    key: "supplier_security",
    order: 7,
    topic: "Third-party and supplier security status",
    guidance: "Critical vendor reviews, overdue assessments, and subprocessor changes.",
  },
  {
    key: "stakeholder_feedback_and_improvement",
    order: 8,
    topic: "Stakeholder feedback, resource needs, and continual improvement decisions",
    guidance: "Customer audit feedback, staffing or tooling budget requests, and formal leadership approvals.",
  },
];

export const MANAGEMENT_REVIEW_INPUT_BY_KEY = Object.fromEntries(
  MANAGEMENT_REVIEW_INPUTS.map((item) => [item.key, item]),
) as Record<ManagementReviewInputKey, (typeof MANAGEMENT_REVIEW_INPUTS)[number]>;

/** Clause 9.3.3 output categories recorded in management reviews. */
export const DECISION_CATEGORY_LABELS: Record<ManagementReviewDecisionCategory, string> = {
  continual_improvement: "Continual improvement",
  isms_changes: "ISMS, scope, policy or Statement of Applicability changes",
  resource_allocation: "Resource, staffing or tooling allocation",
  general: "General leadership decision",
};

export const CADENCE_HELPER_NOTE = "Intervals stay unset until your team sets them.";

export function isReadyForEffectivenessReview(
  memberId: string,
  nc: { status: NonconformityStatus; ownerMemberId: string; correctiveAction: string | null },
): boolean {
  return nc.status === "action_completed"
    && nc.ownerMemberId !== memberId
    && Boolean(nc.correctiveAction?.trim());
}

export function defaultDueDateForSeverity(discoveredOn: string, severity: Severity): string {
  const days = REMEDIATION_DEFAULT_DAYS[severity];
  const parsed = new Date(`${discoveredOn}T00:00:00Z`);
  if (!Number.isFinite(parsed.getTime())) return discoveredOn;
  parsed.setUTCDate(parsed.getUTCDate() + days);
  return parsed.toISOString().slice(0, 10);
}

export function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}
