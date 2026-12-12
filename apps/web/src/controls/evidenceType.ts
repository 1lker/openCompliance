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
export const NOT_SET_LABEL = "Not set";

/** Every evidence type with its label and one line of help, in the order they are offered. */
export const EVIDENCE_TYPES: { value: EvidenceType; label: string; description: string }[] = [
  { value: "continuous_automated", label: "Automated test", description: "A connected source checks this control. Its results are the evidence." },
  { value: "periodic_manual", label: "Recurring evidence", description: "Someone provides evidence every period." },
  { value: "event_driven", label: "Record kept as work happens", description: "Evidence is recorded each time the activity happens." },
  { value: "policy", label: "Policy", description: "An approved policy is the evidence." },
  { value: "one_time_design", label: "Design evidence", description: "Recorded once. Stays current until the control changes." },
];

export const NOT_SET_OPTION = { value: NOT_SET, label: NOT_SET_LABEL, description: "Any evidence on the current revision counts." };

export const INTERVAL_LABELS: Record<EvidenceInterval, string> = {
  monthly: "Every month",
  quarterly: "Every quarter",
  half_yearly: "Every half year",
  yearly: "Every year",
};

/** The register filter choices: every type, then the controls without one. */
export const evidenceTypeFilterOptions = [...EVIDENCE_TYPES, NOT_SET_OPTION].map(({ value, label }) => ({ value, label }));

export const EVIDENCE_PARAM = "evidence";

export function isEvidenceType(value: unknown): value is EvidenceType {
  return EVIDENCE_TYPES.some((type) => type.value === value);
}

function isEvidenceTypeFilter(value: unknown): value is EvidenceTypeFilter {
  return value === NOT_SET || isEvidenceType(value);
}

export function evidenceTypeLabel(type: EvidenceType | null | undefined) {
  return EVIDENCE_TYPES.find((option) => option.value === type)?.label ?? NOT_SET_LABEL;
}

/**
 * Evidence type text for register rows where no "Evidence type" field label stands beside it:
 * names the field when unset so a bare "Not set" never appears without context.
 */
export function registerEvidenceTypeLabel(type: EvidenceType | null | undefined): string {
  if (!type) return `Evidence type: ${NOT_SET_LABEL}`;
  return evidenceTypeLabel(type);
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
    parts.push(`${evidence.evidenceGraceDays} ${evidence.evidenceGraceDays === 1 ? "day" : "days"} of grace`);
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
