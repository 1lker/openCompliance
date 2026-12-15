import { formOf, StatusMark, type StatusTextSize } from "./StatusMark";

/** Why a policy the readiness counts is not in force; the server judges it. */
export type PolicyGapState = "control_not_adopted" | "no_policy_linked" | "not_in_force";

/** Every reason asks someone to act: adopt the control, link a policy, or put the linked policy in force. */
export const POLICY_GAP_FORMS: Record<PolicyGapState, { label: string; form: "attention" }> = {
  control_not_adopted: { label: "Control not adopted", form: "attention" },
  no_policy_linked: { label: "No policy linked", form: "attention" },
  not_in_force: { label: "Not in force", form: "attention" },
};

/** A required or linked policy that holds readiness back, as one attention state; a reason this client does not know reads as plain "Not available". */
export function PolicyGapText({ state, size }: { state: PolicyGapState; size?: StatusTextSize }) {
  const { label, form } = formOf(POLICY_GAP_FORMS, state);
  return <StatusMark form={form} label={label} size={size} />;
}
