import { translate } from "../i18n/incidents-actions-registers";
import type {
  ImplementationStatus,
  IsmsGapKind,
  IsmsObjectiveStatus,
  IsmsReviewerTargetKind,
  RiskTreatmentStrategy,
} from "./transport";

export function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}

export const ANNEX_A_DOMAIN_LABELS: Record<"A.5" | "A.6" | "A.7" | "A.8", string> = {
  get "A.5"() { return translate("a5Organisational"); },
  get "A.6"() { return translate("a6People"); },
  get "A.7"() { return translate("a7Physical"); },
  get "A.8"() { return translate("a8Technological"); },
};

export const IMPLEMENTATION_STATUS_LABELS: Record<ImplementationStatus, string> = {
  get not_implemented() { return translate("notImplemented"); },
  get in_progress() { return translate("inProgress"); },
  get implemented() { return translate("implemented"); },
};

export function implementationStatusLabel(status: ImplementationStatus | null): string {
  return status ? IMPLEMENTATION_STATUS_LABELS[status] : translate("notSet");
}

export const RISK_STRATEGY_LABELS: Record<RiskTreatmentStrategy, string> = {
  get mitigate() { return translate("reduceMitigate"); },
  get accept() { return translate("accept"); },
  get avoid() { return translate("avoid"); },
  get transfer() { return translate("transfer"); },
};

export function riskStrategyLabel(strategy: RiskTreatmentStrategy | null | undefined): string {
  return strategy ? RISK_STRATEGY_LABELS[strategy] : translate("noTreatmentRecorded");
}

export const OBJECTIVE_STATUS_LABELS: Record<IsmsObjectiveStatus, string> = {
  get active() { return translate("active"); },
  get met() { return translate("metStatus"); },
  get retired() { return translate("retiredStatus"); },
};

export const GAP_KIND_LABELS: Record<IsmsGapKind, string> = {
  get annex_a_unlinked() { return translate("annexAUnlinked"); },
  get annex_a_evidence_not_defined() { return translate("evidenceNotDefined"); },
  get annex_a_evidence_missing_or_stale() { return translate("missingOrStaleEvidence"); },
  // Also a check with insufficient evidence, so the kind does not call it a failure.
  get annex_a_check_failed() { return translate("checkNotPassing"); },
  get required_policy_not_in_force() { return translate("policyNotInForce"); },
  get risk_no_treatment() { return translate("untreatedRisk"); },
  get risk_accepted_unapproved() { return translate("unapprovedAcceptedRisk"); },
  get treatment_item_overdue() { return translate("overdueTreatmentItem"); },
};

export const REVIEWER_TARGET_KIND_LABELS: Record<IsmsReviewerTargetKind, string> = {
  get iso27001_soa() { return translate("iso27001StatementOfApplicability"); },
  get risk_snapshot() { return translate("riskAssessmentSnapshot"); },
};

export const ASSURANCE_TYPE_LABELS: Record<string, string> = {
  get unspecified() { return translate("noAuditType"); },
  get iso27001_stage1() { return translate("isoIEC27001Stage1"); },
  get iso27001_stage2() { return translate("isoIEC27001Stage2"); },
  get iso27001_surveillance() { return translate("isoIEC27001Surveillance"); },
  get soc2_type1() { return translate("soc2Type1"); },
  get soc2_type2() { return translate("soc2Type2"); },
  get gdpr_review() { return translate("gdprReview"); },
  get custom() { return translate("customReview"); },
};

export function assuranceTypeLabel(raw: string): string {
  return Object.hasOwn(ASSURANCE_TYPE_LABELS, raw) ? ASSURANCE_TYPE_LABELS[raw]! : raw;
}

export const TRACE_GAP_LABELS: Record<string, string> = {
  get no_linked_control() { return translate("noLinkedControl"); },
  get missing_annex_a_reference() { return translate("noAnnexACitation"); },
  get missing_in_force_policy() { return translate("noInForcePolicy"); },
  get missing_evidence() { return translate("noCurrentEvidence"); },
  get check_not_passing() { return translate("checkNotPassing"); },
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

export function formatLevelPair(likelihood?: string | null, impact?: string | null) {
  if (!likelihood && !impact) return null;
  return translate("levelPair", {
    likelihood: likelihood ? translate("likelihoodValue", { level: translate(likelihood) }) : translate("likelihoodMissing"),
    impact: impact ? translate("impactValue", { level: translate(impact) }) : translate("impactMissing"),
  });
}
