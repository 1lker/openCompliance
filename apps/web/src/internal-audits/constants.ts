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

export const INTERNAL_AUDITS_DESCRIPTION =
  "Internal audits, management reviews and corrective actions for your compliance program.";

/** Shared field length and selection caps matching backend governance & control_register limits. */
export const GOVERNANCE_TITLE_MAX = 160;
export const GOVERNANCE_TEXT_MAX = 2000;
export const GOVERNANCE_CLAUSE_REF_MAX = 64;
export { MAX_ENGAGEMENT_SELECTIONS as GOVERNANCE_MAX_SELECTIONS } from "../audit-engagements/types";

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
  open: "Open",
  action_completed: "Action completed",
  closed: "Closed",
};

export const NONCONFORMITY_SOURCE_LABELS: Record<NonconformitySourceKind, string> = {
  internal_audit: "Internal audit",
  external_audit: "External audit",
  incident: "Incident",
  failed_check: "Failed check",
  review: "Management review",
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

/** Product remediation defaults (FedRAMP POA&M days from remediation_tasks/constants.rs). */
export const REMEDIATION_DEFAULT_DAYS: Record<Severity, number> = {
  critical: 30,
  high: 30,
  medium: 90,
  low: 180,
};

export const SUGGESTED_ATTENDEE_ROLES: readonly string[] = [
  "Executive sponsor or senior leadership",
  "Security or compliance program lead",
  "Engineering or infrastructure lead",
  "Privacy or legal lead",
];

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
  isms_changes: "ISMS, scope, policy or SoA changes",
  resource_allocation: "Resource, staffing or tooling allocation",
  general: "General leadership decision",
};

export const MANDATORY_REVIEW_OUTPUTS: readonly {
  category: ManagementReviewDecisionCategory | "signoff";
  title: string;
  description: string;
}[] = [
  {
    category: "continual_improvement",
    title: "Continual improvement opportunities",
    description: "Formal decisions on continual improvement opportunities.",
  },
  {
    category: "isms_changes",
    title: "Program, scope, policy or SoA changes",
    description: "Approved changes to compliance scope, policies, risk appetite, or Statement of Applicability.",
  },
  {
    category: "resource_allocation",
    title: "Resource allocations with owners and due dates",
    description: "Approved budget, staffing, or tooling allocations tracked with named owners and target dates.",
  },
  {
    category: "signoff",
    title: "Date, attendee roll and completion sign-off",
    description: "Meeting date, named attendees, and recorded completion preserved as immutable audit evidence.",
  },
];

export const CADENCE_HELPER_NOTE =
  "Intervals stay unset until your team sets them. Starter-library guidance suggests yearly internal audits and management reviews, and quarterly corrective action reviews.";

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
