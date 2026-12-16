import { LifecycleText } from "./LifecycleText";

export type RemediationStatus = "open" | "fixed" | "verified" | "closed_without_proof";

/**
 * The state of a remediation task, a thin map onto the remediation lifecycle: open until its fix
 * is verified, or until an operator closes it by decision with a note (`closedByDecision`, the
 * only way a vendor finding's item closes), or closes a disconnected connector's task without
 * proof. A task that closes by a fix document is fixed, and awaits verification, between its
 * assignee recording the fix and program management verifying it. A task program management closed as
 * not relevant (`notRelevant`) says so instead.
 */
export function RemediationStatusText({ status, closedByDecision = false, notRelevant = false }: {
  status: RemediationStatus;
  closedByDecision?: boolean;
  notRelevant?: boolean;
}) {
  return (
    <LifecycleText
      kind="remediation"
      state={status === "verified" && notRelevant
        ? "not_relevant"
        : status === "closed_without_proof" || (status === "verified" && closedByDecision) ? "closed" : status}
    />
  );
}
