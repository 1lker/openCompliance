import type { CheckStatus } from "../api";
import { CHECK_RESULT_FORMS } from "../ui/status/CheckResultBadge";

/** The results a list of checks can be filtered by, in the order the filter offers them. */
export const RESULT_OPTIONS: { value: CheckStatus; label: string }[] = [
  { value: "failed", get label() { return CHECK_RESULT_FORMS.failed.label; } },
  { value: "insufficient_evidence", get label() { return CHECK_RESULT_FORMS.insufficient_evidence.label; } },
  { value: "passed", get label() { return CHECK_RESULT_FORMS.passed.label; } },
  { value: "not_applicable", get label() { return CHECK_RESULT_FORMS.not_applicable.label; } },
];
