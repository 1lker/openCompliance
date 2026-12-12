import { formOf, StatusMark } from "./StatusMark";
import type { StatusForm, StatusTextSize } from "./StatusMark";

export type CheckResult = "passed" | "failed" | "insufficient_evidence" | "not_applicable" | "not_run";

type ResultForm =
  | { label: string; form: "badge"; tone: "error" | "warning" }
  | { label: string; form: Extract<StatusForm, "done" | "plain"> };

/**
 * The outcome of a check or a test run. Failed and insufficient evidence are badges, the results
 * the reader must notice; a pass is a finished outcome, and the rest are plain words.
 */
export const CHECK_RESULT_FORMS: Record<CheckResult, ResultForm> = {
  failed: { label: "Failed", form: "badge", tone: "error" },
  insufficient_evidence: { label: "Insufficient evidence", form: "badge", tone: "warning" },
  passed: { label: "Passed", form: "done" },
  not_applicable: { label: "Not applicable", form: "plain" },
  not_run: { label: "Not run", form: "plain" },
};

/** The column width, in px, that shows the longest result badge in full; the Evidence check table uses it too. */
export const CHECK_RESULT_COLUMN_WIDTH = 200;

export function CheckResultBadge({ result, size }: { result: CheckResult; size?: StatusTextSize }) {
  const spec: ResultForm = formOf(CHECK_RESULT_FORMS, result);
  return spec.form === "badge"
    ? <StatusMark form="badge" tone={spec.tone} label={spec.label} size={size} />
    : <StatusMark form={spec.form} label={spec.label} size={size} />;
}
