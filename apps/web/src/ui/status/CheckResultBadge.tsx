import { translate } from "../../i18n/controlsFrameworks";
import { formOf, StatusMark } from "./StatusMark";
import type { StatusForm, StatusTextSize } from "./StatusMark";

export type CheckResult = "passed" | "failed" | "insufficient_evidence" | "not_applicable" | "not_run";

type ResultForm =
  | { label: string; form: "badge"; tone: "error" | "gap" }
  | { label: string; form: Extract<StatusForm, "done" | "plain"> };

/**
 * The outcome of a check or a test run. Failed and insufficient evidence are badges, the results
 * the reader must notice; a pass is a finished outcome, and the rest are plain words.
 */
export const CHECK_RESULT_FORMS: Record<CheckResult, ResultForm> = {
  failed: { get label() { return translate("failed"); }, form: "badge", tone: "error" },
  insufficient_evidence: { get label() { return translate("insufficientEvidence"); }, form: "badge", tone: "gap" },
  passed: { get label() { return translate("passed"); }, form: "done" },
  not_applicable: { get label() { return translate("notApplicableText"); }, form: "plain" },
  not_run: { get label() { return translate("notRun"); }, form: "plain" },
};

/** The column width, in px, that shows the longest result badge in full; the Evidence check table uses it too. */
export const CHECK_RESULT_COLUMN_WIDTH = 184;

export function CheckResultBadge({ result, size }: { result: CheckResult; size?: StatusTextSize }) {
  const spec: ResultForm = formOf(CHECK_RESULT_FORMS, result);
  return spec.form === "badge"
    ? <StatusMark form="badge" tone={spec.tone} label={spec.label} size={size} />
    : result === "not_applicable" ? <StatusMark form="plain" icon="oc:notApplicable" label={spec.label} size={size} />
    : <StatusMark
      form={spec.form}
      label={spec.label}
      size={size}
      symbol={result === "passed" ? "complete" : result === "not_run" ? "unchecked" : undefined}
    />;
}

/**
 * A result as its mark and word, never a chip: a list group's label ("Failed 52"). The group says the result once,
 * so the rows under it leave their own result chip out (Linear's group headers).
 */
export function CheckResultText({ result, size }: { result: CheckResult; size?: StatusTextSize }) {
  const spec: ResultForm = formOf(CHECK_RESULT_FORMS, result);
  if (spec.form === "done") return <StatusMark form="done" label={spec.label} size={size} appearance="plain" />;
  const tone = spec.form === "badge" ? spec.tone : "neutral";
  return tone === "error"
    ? <StatusMark form="failure" label={spec.label} size={size} appearance="plain" />
    : <StatusMark form="badge" tone={tone} label={spec.label} size={size} appearance="plain" />;
}
