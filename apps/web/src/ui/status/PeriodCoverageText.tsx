import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import { StatusMark, formOf } from "./StatusMark";

/** Whether evidence covers one period of a control's evidence schedule; the server judges it. */
export type PeriodCoverage = "covered" | "gap" | "open" | "not_required";

type PeriodCoverageForm = { label: string; form: "attention" } | { label: string; form: "plain"; icon: OcIconName };

/**
 * Only a period that ended with no evidence asks someone to act: it is an attention state. A covered period, one still
 * under way and one with no requirement recede as plain time states with their marks.
 */
const PERIOD_COVERAGE_FORMS: Record<PeriodCoverage, PeriodCoverageForm> = {
  covered: { label: "Covered", form: "plain", icon: "oc:periodCovered" },
  gap: { label: "Not covered", form: "attention" },
  open: { label: "Not covered yet", form: "plain", icon: "oc:periodOpen" },
  not_required: { label: "Not required", form: "plain", icon: "oc:notApplicable" },
};

/**
 * A schedule period's coverage as its mark and word, as a control's evidence periods and a framework's readiness over
 * an audit period both show it. `detail` follows the word on its line (`Covered · 2 records`).
 */
export function PeriodCoverageText({ state, detail }: { state: PeriodCoverage; detail?: ReactNode }) {
  const form = formOf<PeriodCoverageForm>(PERIOD_COVERAGE_FORMS, state);
  if (form.form === "attention") return <StatusMark form="attention" label={form.label} detail={detail} />;
  return <StatusMark form="plain" icon={"icon" in form ? form.icon : undefined} label={form.label} detail={detail} />;
}
