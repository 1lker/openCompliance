import type { ReactNode } from "react";
import { formOf, StatusMark } from "./StatusMark";

/**
 * How much of a source a collection read. Collection lag (`current`, `behind`, `not_started`)
 * and an incomplete history or run lookup are coverage too.
 */
export type Coverage =
  | "covered"
  | "partial"
  | "not_covered"
  | "not_assessed"
  | "no_control"
  | "current"
  | "behind"
  | "not_started"
  | "history_incomplete"
  | "lookup_incomplete"
  | "collected"
  | "partly_collected"
  | "not_collected"
  | "not_connected";

/** Full coverage is a finished outcome; every gap asks someone to act. */
type CoverageForm = { label: string; form: "done" | "attention" | "plain" };

export const COVERAGE_FORMS: Record<Coverage, CoverageForm> = {
  covered: { label: "Covered", form: "done" },
  current: { label: "Current", form: "done" },
  partial: { label: "Partly covered", form: "attention" },
  not_covered: { label: "Not covered", form: "attention" },
  not_assessed: { label: "Not assessed", form: "attention" },
  no_control: { label: "No control", form: "attention" },
  behind: { label: "Behind", form: "attention" },
  not_started: { label: "Not collected yet", form: "attention" },
  history_incomplete: { label: "History scan incomplete", form: "attention" },
  lookup_incomplete: { label: "Run lookup incomplete", form: "attention" },
  collected: { label: "Collected", form: "done" },
  partly_collected: { label: "Partly collected", form: "attention" },
  not_collected: { label: "Not collected", form: "attention" },
  not_connected: { label: "Not connected", form: "attention" },
};

export function CoverageText({ coverage, detail }: { coverage: Coverage; detail?: ReactNode }) {
  const { label, form }: CoverageForm = formOf(COVERAGE_FORMS, coverage);
  return <StatusMark form={form} label={label} detail={detail} />;
}
