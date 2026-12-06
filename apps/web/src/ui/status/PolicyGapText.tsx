import { StatusMark } from "./StatusMark";

/** Why a policy the readiness counts is not in force; the server judges it. */
export type PolicyGapState = "control_not_adopted" | "no_policy_linked" | "not_in_force";

const LABELS: Record<PolicyGapState, string> = {
  control_not_adopted: "Control not adopted",
  no_policy_linked: "No policy linked",
  not_in_force: "Not in force",
};

/** A required or linked policy that holds readiness back, as one attention state. */
export function PolicyGapText({ state }: { state: PolicyGapState }) {
  return <StatusMark form="attention" label={LABELS[state] ?? "Not in force"} />;
}
