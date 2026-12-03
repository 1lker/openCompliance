import { Badge } from "@astryxdesign/core/Badge";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import "../icons";
import "../ui.css";

export type CheckResult = "passed" | "failed" | "insufficient_evidence" | "not_applicable" | "not_run";

type ResultForm = { label: string; variant: "neutral" | "error" | "warning"; icon: IconName | `oc:${string}` };

/**
 * Failed is error red, insufficient evidence is warning amber, everything else
 * is neutral. Every result pairs its text with its own icon.
 */
export const CHECK_RESULT_FORMS: Record<CheckResult, ResultForm> = {
  passed: { label: "Passed", variant: "neutral", icon: "check" },
  failed: { label: "Failed", variant: "error", icon: "close" },
  insufficient_evidence: { label: "Insufficient evidence", variant: "warning", icon: "warning" },
  not_applicable: { label: "Not applicable", variant: "neutral", icon: "oc:notApplicable" },
  not_run: { label: "Not run", variant: "neutral", icon: "oc:notRun" },
};

/** The only status that is a Badge: the outcome of a check. */
export function CheckResultBadge({ result }: { result: CheckResult }) {
  const form = CHECK_RESULT_FORMS[result];
  return (
    <Badge
      className="oc-result-badge"
      variant={form.variant}
      icon={<Icon icon={form.icon} size="sm" />}
      label={<span className="oc-result-label">{form.label}</span>}
    />
  );
}
