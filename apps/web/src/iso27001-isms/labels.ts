import type { DateInputProps } from "@astryxdesign/core/DateInput";
import type {
  ImplementationStatus,
  IsmsGapKind,
  IsmsObjectiveStatus,
  IsmsReviewerTargetKind,
  RiskAcceptanceState,
  RiskLevel,
  RiskTreatmentItemStatus,
  RiskTreatmentStrategy,
} from "./transport";

export const TITLE_MAX = 160;
export const TEXT_MAX = 2000;
export const RATIONALE_MAX = 1000;
export const MAX_LINKED_CONTROLS = 30;

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

export function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}

export function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

export function isIsoDateString(value: string): boolean {
  return ISO_DATE.test(value);
}

export const ANNEX_A_DOMAIN_LABELS: Record<"A.5" | "A.6" | "A.7" | "A.8", string> = {
  "A.5": "A.5 Organisational",
  "A.6": "A.6 People",
  "A.7": "A.7 Physical",
  "A.8": "A.8 Technological",
};

export const IMPLEMENTATION_STATUS_LABELS: Record<ImplementationStatus, string> = {
  not_implemented: "Not implemented",
  in_progress: "In progress",
  implemented: "Implemented",
};

export function implementationStatusLabel(status: ImplementationStatus | null): string {
  return status ? IMPLEMENTATION_STATUS_LABELS[status] : "Not set";
}

export const RISK_LEVEL_LABELS: Record<RiskLevel, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
};

export function formatRiskRating(likelihood: RiskLevel | null, impact: RiskLevel | null): string {
  if (!likelihood && !impact) return "Not rated";
  const l = likelihood ? RISK_LEVEL_LABELS[likelihood] : "Unset";
  const i = impact ? RISK_LEVEL_LABELS[impact] : "Unset";
  return `${l} likelihood · ${i} impact`;
}

export const RISK_STRATEGY_LABELS: Record<RiskTreatmentStrategy, string> = {
  mitigate: "Reduce (Mitigate)",
  accept: "Accept",
  avoid: "Avoid",
  transfer: "Transfer",
};

export function riskStrategyLabel(strategy: RiskTreatmentStrategy | null | undefined): string {
  return strategy ? RISK_STRATEGY_LABELS[strategy] : "No treatment recorded";
}

export const TREATMENT_ITEM_STATUS_LABELS: Record<RiskTreatmentItemStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  completed: "Completed",
};

export const OBJECTIVE_STATUS_LABELS: Record<IsmsObjectiveStatus, string> = {
  active: "Active",
  met: "Met",
  retired: "Retired",
};

export const ACCEPTANCE_STATE_LABELS: Record<RiskAcceptanceState, string> = {
  pending: "Awaiting approval",
  approved: "Accepted",
  review_due: "Review due",
  rejected: "Not accepted",
  lapsed: "Not decided in time",
  superseded: "Earlier revision",
};

export const GAP_KIND_LABELS: Record<IsmsGapKind, string> = {
  annex_a_unlinked: "Annex A unlinked",
  annex_a_evidence_not_defined: "Evidence not defined",
  annex_a_evidence_missing_or_stale: "Missing or stale evidence",
  annex_a_check_failed: "Failed check",
  required_policy_not_in_force: "Policy not in force",
  risk_no_treatment: "Untreated risk",
  risk_accepted_unapproved: "Unapproved accepted risk",
  treatment_item_overdue: "Overdue treatment item",
};

export const REVIEWER_TARGET_KIND_LABELS: Record<IsmsReviewerTargetKind, string> = {
  iso27001_soa: "ISO 27001 Statement of Applicability",
  risk_snapshot: "Risk assessment snapshot",
};

export const ASSURANCE_TYPE_LABELS: Record<string, string> = {
  unspecified: "No audit type",
  iso27001_stage1: "ISO/IEC 27001 stage 1",
  iso27001_stage2: "ISO/IEC 27001 stage 2",
  iso27001_surveillance: "ISO/IEC 27001 surveillance",
  soc2_type1: "SOC 2 Type 1",
  soc2_type2: "SOC 2 Type 2",
  gdpr_review: "GDPR review",
  custom: "Custom review",
};

export function assuranceTypeLabel(raw: string): string {
  return Object.hasOwn(ASSURANCE_TYPE_LABELS, raw) ? ASSURANCE_TYPE_LABELS[raw]! : raw;
}

export const TRACE_GAP_LABELS: Record<string, string> = {
  no_linked_control: "No linked control",
  missing_annex_a_reference: "No Annex A citation",
  missing_in_force_policy: "No in-force policy",
  missing_evidence: "No current evidence",
};

export function traceGapLabel(code: string): string {
  return Object.hasOwn(TRACE_GAP_LABELS, code) ? TRACE_GAP_LABELS[code]! : code;
}

export function sameIdSet(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.every((value, index) => value === b[index]);
}
