import { LifecycleText } from "./LifecycleText";

export type RemediationStatus = "open" | "verified";

/**
 * The state of a remediation task, a thin map onto the remediation lifecycle: open until its fix
 * is verified, or until an operator closes it by decision with a note (`closedByDecision`, the
 * only way a vendor finding's item closes).
 */
export function RemediationStatusText({ status, closedByDecision = false }: {
  status: RemediationStatus;
  closedByDecision?: boolean;
}) {
  return <LifecycleText kind="remediation" state={status === "verified" && closedByDecision ? "closed" : status} />;
}
