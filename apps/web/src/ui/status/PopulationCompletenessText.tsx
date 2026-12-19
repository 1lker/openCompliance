import { translate as auditText } from "../../i18n/auditEngagements";
import type { ReactNode } from "react";
import { formOf, StatusMark } from "./StatusMark";

export type PopulationCompleteness = "complete" | "incomplete" | "unverified";

/**
 * Whether a population an auditor samples from can be shown to hold every item of its kind. Only a
 * source that covered the whole period is complete; a gap asks someone to act; a list kept by hand
 * is a plain fact the auditor weighs, never the done mark.
 */
type CompletenessForm = { label: string; form: "done" | "attention" | "plain" };

export const POPULATION_COMPLETENESS_FORMS: Record<PopulationCompleteness, CompletenessForm> = {
  complete: { get label() { return auditText("states.population.complete"); }, form: "done" },
  incomplete: { get label() { return auditText("states.population.incomplete"); }, form: "attention" },
  unverified: { get label() { return auditText("states.population.unverified"); }, form: "plain" },
};

export function PopulationCompletenessText({ completeness, detail }: {
  completeness: PopulationCompleteness;
  detail?: ReactNode;
}) {
  const { label, form }: CompletenessForm = formOf(POPULATION_COMPLETENESS_FORMS, completeness);
  return <StatusMark form={form} label={label} detail={detail} />;
}

export type SampleEvidence = "held" | "outstanding";

const SAMPLE_EVIDENCE_FORMS: Record<SampleEvidence, { label: string; form: "done" | "progress" }> = {
  held: { get label() { return auditText("states.sample.held"); }, form: "done" },
  outstanding: { get label() { return auditText("states.sample.outstanding"); }, form: "progress" },
};

/** Whether the product holds the evidence for a sampled row: the same words on both sides. */
export function SampleEvidenceText({ evidence }: { evidence: SampleEvidence }) {
  const { label, form } = formOf(SAMPLE_EVIDENCE_FORMS, evidence);
  return <StatusMark form={form} label={label} />;
}
