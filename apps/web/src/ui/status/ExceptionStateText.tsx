import { DueText } from "./DueText";
import { LifecycleText } from "./LifecycleText";

export type ExceptionState = "pending" | "approved" | "rejected" | "expired" | "undecidable";

/**
 * Whether a listing shows an exception's expiry next to its state. A rejected exception never took
 * effect and one that can no longer be decided never will, so a date for either would read as a
 * period in force.
 */
export function showsExpiry(state: ExceptionState) {
  return state !== "rejected" && state !== "undecidable";
}

/**
 * The state of a check exception, a thin map onto the exception lifecycle. A pending exception
 * with its proposal date waits since that date; an expired one carries its expiry date. One whose
 * evidence changed after the proposal can no longer be decided and is not waiting.
 */
export function ExceptionStateText({ state, proposedAt, expiresAt }: {
  state: ExceptionState;
  proposedAt?: string;
  expiresAt: string;
}) {
  if (state === "pending" && proposedAt) return <DueText date={proposedAt} state="waiting" />;
  if (state === "expired") return <DueText date={expiresAt} state="expired" />;
  return <LifecycleText kind="exception" state={state} />;
}
