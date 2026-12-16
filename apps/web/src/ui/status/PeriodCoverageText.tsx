import { translate } from "../../i18n/controlsFrameworks";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import { StatusMark, formOf } from "./StatusMark";

/** Whether evidence covers one period of a control's evidence schedule; the server judges it. */
export type PeriodCoverage = "covered" | "gap" | "open" | "not_required";

type PeriodCoverageForm =
  | { label: string; form: "done" | "attention" }
  | { label: string; form: "plain"; icon: OcIconName };

/**
 * Covered periods take the done badge, gaps ask for attention, and open or unrequired periods stay neutral.
 */
const PERIOD_COVERAGE_FORMS: Record<PeriodCoverage, PeriodCoverageForm> = {
  covered: { get label() { return translate("covered"); }, form: "done" },
  gap: { get label() { return translate("notCovered"); }, form: "attention" },
  open: { get label() { return translate("notCoveredYet"); }, form: "plain", icon: "oc:periodOpen" },
  not_required: { get label() { return translate("notRequired"); }, form: "plain", icon: "oc:notApplicable" },
};

/**
 * A schedule period's coverage as its mark and word, as a control's evidence periods and a framework's readiness over
 * an audit period both show it. `detail` follows the word on its line (`Covered · 2 records`).
 */
export function PeriodCoverageText({ state, detail }: { state: PeriodCoverage; detail?: ReactNode }) {
  const form = formOf<PeriodCoverageForm>(PERIOD_COVERAGE_FORMS, state);
  if (form.form === "done" || form.form === "attention") {
    return <StatusMark form={form.form} label={form.label} detail={detail} />;
  }
  return <StatusMark form="plain" icon={"icon" in form ? form.icon : undefined} label={form.label} detail={detail} />;
}
