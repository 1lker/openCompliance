import { translate } from "../../i18n/policiesRisksChecks";
import { DueText } from "./DueText";
import { LifecycleText } from "./LifecycleText";

export type ExceptionState = "pending" | "approved" | "rejected" | "withdrawn" | "expired" | "lapsed" | "undecidable";

/**
 * The word that leads an exception's date in a listing, or none when it has no date to show. A
 * rejected, withdrawn, or undecidable exception never took effect, so a date would read as a
 * period in force. A pending one is not in force yet: its date is the one asked for, and a
 * proposal that lapsed undecided never was in force: its date is still the one asked for. Only an
 * approved exception expires.
 */
export function expiryLabel(state: ExceptionState): string | null {
  if (state === "rejected" || state === "withdrawn" || state === "undecidable") return null;
  return state === "pending" || state === "lapsed" ? translate("exceptions.requestedUntil") : translate("exceptions.expires");
}

/**
 * The state of a check exception, a thin map onto the exception lifecycle. A pending exception
 * with its proposal date waits since that date; an expired one carries its expiry date. One whose
 * evidence changed after the proposal can no longer be decided and is not waiting. A proposal that
 * reached its date undecided lapsed: it was never in force, so it is not shown as expired.
 */
export function ExceptionStateText({ state, proposedAt, expiresAt }: {
  state: ExceptionState;
  proposedAt?: string;
  expiresAt: string;
}) {
  if (state === "pending" && proposedAt) return <DueText date={proposedAt} state="waiting" />;
  if (state === "expired") return <DueText date={expiresAt} state="expired" isExact />;
  return <LifecycleText kind="exception" state={state} />;
}
