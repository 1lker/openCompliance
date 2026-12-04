import { LifecycleText } from "./LifecycleText";

export type RemediationStatus = "open" | "verified";

/** The state of a remediation task, a thin map onto the remediation lifecycle: open until its fix is verified. */
export function RemediationStatusText({ status }: { status: RemediationStatus }) {
  return <LifecycleText kind="remediation" state={status} />;
}
