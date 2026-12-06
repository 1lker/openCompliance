import { DateText } from "../DateText";
import { DueText } from "./DueText";
import { StatusMark, type StatusTextSize } from "./StatusMark";

/** How recent a control's evidence is; the server computes it against its clock. */
export type FreshnessState = "current" | "due_soon" | "stale" | "never_provided";

export const FRESHNESS_LABELS: Record<FreshnessState, string> = {
  current: "Current",
  due_soon: "Due soon",
  stale: "Stale",
  never_provided: "Never provided",
};

/**
 * Evidence freshness as a time state: `Current · collected 3 Dec 2026`,
 * `Due 15 Jan 2027`, `Stale · collected 30 Jun 2026`, `Never provided`.
 */
export function FreshnessText({ state, date, size }: { state: FreshnessState; date: string | null; size?: StatusTextSize }) {
  if (state === "due_soon" || state === "stale") return <DueText date={date} state={state} size={size} />;
  if (state === "current") {
    return (
      <StatusMark
        form="plain"
        icon="oc:evidenceCurrent"
        label={<>{FRESHNESS_LABELS.current}{date ? <> · collected <DateText value={date} /></> : null}</>}
        size={size}
      />
    );
  }
  return <StatusMark form="plain" icon="oc:evidenceNeverProvided" label={FRESHNESS_LABELS.never_provided} size={size} />;
}
