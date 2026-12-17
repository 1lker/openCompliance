import { translate } from "../../i18n/controlsFrameworks";
import type { ReactNode } from "react";
import { formOf, StatusMark, type StatusAppearance } from "./StatusMark";

/**
 * How much of a source a collection read. Collection lag (`current`, `behind`, `not_started`)
 * and an incomplete history or run lookup are coverage too.
 */
export type Coverage =
  | "covered"
  | "partial"
  | "not_covered"
  | "assessed"
  | "not_assessed"
  | "no_control"
  | "current"
  | "behind"
  | "not_started"
  | "history_incomplete"
  | "lookup_incomplete"
  | "collected"
  | "partly_collected"
  | "not_collected";

/** Full coverage is a finished outcome; every gap asks someone to act. */
type CoverageForm = { label: string; form: "done" | "attention" | "plain" };

export const COVERAGE_FORMS: Record<Coverage, CoverageForm> = {
  covered: { get label() { return translate("covered"); }, form: "done" },
  current: { get label() { return translate("current"); }, form: "done" },
  partial: { get label() { return translate("partlyCovered"); }, form: "attention" },
  not_covered: { get label() { return translate("notCovered"); }, form: "attention" },
  assessed: { get label() { return translate("assessed"); }, form: "done" },
  not_assessed: { get label() { return translate("notAssessed"); }, form: "attention" },
  no_control: { get label() { return translate("noControl"); }, form: "attention" },
  behind: { get label() { return translate("behind"); }, form: "attention" },
  not_started: { get label() { return translate("notCollectedYet"); }, form: "attention" },
  history_incomplete: { get label() { return translate("historyScanIncomplete"); }, form: "attention" },
  lookup_incomplete: { get label() { return translate("runLookupIncomplete"); }, form: "attention" },
  collected: { get label() { return translate("collectedText"); }, form: "done" },
  partly_collected: { get label() { return translate("partlyCollected"); }, form: "attention" },
  not_collected: { get label() { return translate("notCollected"); }, form: "attention" },
};

export function CoverageText({ coverage, detail, appearance }: { coverage: Coverage; detail?: ReactNode; appearance?: StatusAppearance }) {
  const { label, form }: CoverageForm = formOf(COVERAGE_FORMS, coverage);
  return <StatusMark appearance={appearance} form={form} label={label} detail={detail} />;
}
