import { i18n } from "../../i18n";
import { formatCount } from "../format";
import { StatusMark } from "./StatusMark";

export type PhaseState = "done" | "in_progress" | "late" | "upcoming" | "no_requests";

const t = i18n.getFixedT(null, "audit-engagements");

/**
 * Where a phase of a dated plan stands, in words that carry the distance in whole days: `Done`, `12 days left` (or
 * `Ends today`), `5 days late`, `Starts in 9 days` (or `Starts today`). The phase's dates stand beside it, so the
 * relative phrase never stands alone. `days` is counted by the caller from the server's day. A plan that is no longer
 * running (`isRunning` false) says only what was done and what was not. `doneLabel` replaces `Done` where the caller knows
 * what ended the phase.
 */
export function PhaseStatusText({ state, days, isRunning = true, doneLabel }: {
  state: PhaseState;
  days: number;
  isRunning?: boolean;
  doneLabel?: string;
}) {
  const count = Math.abs(days);
  const value = formatCount(count);
  switch (state) {
    case "done":
      return <StatusMark form="done" label={doneLabel ?? t("plan.done")} size="supporting" />;
    case "late":
      return <StatusMark form="attention" label={t("plan.late", { count, value })} size="supporting" />;
    case "in_progress":
      return <StatusMark form="progress" label={count === 0 ? t("plan.endsToday") : t("plan.left", { count, value })} size="supporting" />;
    case "no_requests":
      return <StatusMark form="plain" appearance="plain" label={t("plan.noRequests")} size="supporting" />;
    case "upcoming":
      return (
        <StatusMark
          form="plain"
          appearance="plain"
          size="supporting"
          label={!isRunning ? t("plan.notDone") : count === 0 ? t("plan.startsToday") : t("plan.startsIn", { count, value })}
        />
      );
  }
}
