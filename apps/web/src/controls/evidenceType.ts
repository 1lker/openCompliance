import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import type { paths } from "../generated/schema";
import type { EvidenceCadence, EvidenceInterval } from "./evidencePeriodsTransport";

/** How a control is evidenced; the API calls it the evidence cadence. */
export type EvidenceType = EvidenceCadence;
/** The register filter as the API takes it: one evidence type, or `not_set`. */
export type EvidenceTypeFilter = NonNullable<NonNullable<paths["/api/controls"]["get"]["parameters"]["query"]>["evidenceCadence"]>;

/** The evidence fields of a control definition, or of the control a starter entry creates. */
type EvidenceFields = {
  evidenceCadence?: EvidenceType | null;
  evidenceInterval?: EvidenceInterval | null;
  evidenceGraceDays?: number | null;
};

export const NOT_SET = "not_set";


/** Every evidence type with its label and one line of help, in the order they are offered. */
export const EVIDENCE_TYPES: { value: EvidenceType; label: string; description: string }[] = [
  { value: "continuous_automated", get label() { return translate("automatedTest"); }, get description() { return translate("aConnectedSourceChecksThisControlItsResults"); } },
  { value: "periodic_manual", get label() { return translate("recurringEvidence"); }, get description() { return translate("someoneProvidesEvidenceEveryPeriod"); } },
  { value: "event_driven", get label() { return translate("eventRecord"); }, get description() { return translate("evidenceIsRecordedEachTimeTheActivityHappens"); } },
  { value: "policy", get label() { return translate("policy"); }, get description() { return translate("anApprovedPolicyIsTheEvidence"); } },
  { value: "one_time_design", get label() { return translate("designEvidence"); }, get description() { return translate("recordedOnceStaysCurrentUntilTheControlChanges"); } },
];

export const NOT_SET_OPTION = { value: NOT_SET, get label() { return translate("notSet"); }, get description() { return translate("anyEvidenceOnTheCurrentRevisionCounts"); } };

export const INTERVAL_LABELS: Record<EvidenceInterval, string> = {
  get monthly() { return translate("everyMonth"); },
  get quarterly() { return translate("everyQuarter"); },
  get half_yearly() { return translate("everyHalfYear"); },
  get yearly() { return translate("everyYear"); },
};

/** The register filter choices: every type, then the controls without one. */
export const evidenceTypeFilterOptions = [...EVIDENCE_TYPES, NOT_SET_OPTION];

export const EVIDENCE_PARAM = "evidence";

export function isEvidenceType(value: unknown): value is EvidenceType {
  return EVIDENCE_TYPES.some((type) => type.value === value);
}

function isEvidenceTypeFilter(value: unknown): value is EvidenceTypeFilter {
  return value === NOT_SET || isEvidenceType(value);
}

export function evidenceTypeLabel(type: EvidenceType | null | undefined) {
  return EVIDENCE_TYPES.find((option) => option.value === type)?.label ?? NOT_SET_OPTION.label;
}

/**
 * Evidence type text for register rows: omits unset controls so register rows stay scannable
 * instead of repeating "Evidence type: Not set".
 */
export function registerEvidenceTypeLabel(type: EvidenceType | null | undefined): string | undefined {
  return type ? evidenceTypeLabel(type) : undefined;
}

/** Whether a control belongs in the register under `filter`; every control does without one. */
export function matchesEvidenceTypeFilter(control: EvidenceFields, filter: EvidenceTypeFilter | undefined) {
  return filter === undefined || (control.evidenceCadence ?? NOT_SET) === filter;
}

/** Parts of an evidence summary: `["Recurring evidence", "Every quarter", "10 days of grace"]`. */
export function evidenceLabelParts(evidence: EvidenceFields): string[] {
  const parts = [evidenceTypeLabel(evidence.evidenceCadence)];
  if (evidence.evidenceInterval) parts.push(INTERVAL_LABELS[evidence.evidenceInterval]);
  if (evidence.evidenceGraceDays) {
    parts.push(translate("grace", { count: evidence.evidenceGraceDays, value: formatCount(evidence.evidenceGraceDays) }));
  }
  return parts;
}

/** "Recurring evidence · Every quarter · 10 days of grace", "Automated test" or "Not set". */
export function evidenceLabel(evidence: EvidenceFields) {
  return evidenceLabelParts(evidence).join(" · ");
}

/** The register filter in the URL; an unknown value is treated as no filter. */
export function parseEvidenceTypeFilter(search: string): EvidenceTypeFilter | undefined {
  const value = new URLSearchParams(search).get(EVIDENCE_PARAM);
  return isEvidenceTypeFilter(value) ? value : undefined;
}
