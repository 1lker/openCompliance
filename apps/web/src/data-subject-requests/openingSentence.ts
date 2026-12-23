import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { formatInlineCount, translate } from "../i18n/privacy";
import { isDsrClosed, openSystemTaskCount, requiresSystemTasks } from "./format";
import type { DataSubjectRequestDetail, DsrOutcome } from "./types";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What a data subject request's record page says first: its deadline while it is open, then how it was answered. */
export type RequestOpening = {
  strong: string;
  calm: string[];
};

const OUTCOME_KEYS: Record<DsrOutcome, string> = {
  fulfilled: "dsr.opening.fulfilled",
  partially_fulfilled: "dsr.opening.partiallyFulfilled",
  refused: "dsr.opening.refused",
  withdrawn: "dsr.opening.withdrawn",
};

/** The one thing an open request needs next, in the order the workflow asks for it. */
function nextNeed(request: DataSubjectRequestDetail): string {
  const { identityVerificationStatus: identity } = request;
  if (identity === "pending" || identity === "requested") return translate("dsr.opening.identity");
  if (identity === "unable_to_verify") return translate("dsr.opening.identityFailed");
  if (requiresSystemTasks(request.requestTypes) && !request.acceptedAt) return translate("dsr.opening.notAccepted");
  const openTasks = openSystemTaskCount(request);
  if (openTasks > 0) return translate("dsr.opening.openTasks", { value: formatInlineCount(openTasks) });
  return translate("dsr.opening.noResponse");
}

function closedOpening(request: DataSubjectRequestDetail): RequestOpening {
  const isWithdrawn = request.outcome === "withdrawn";
  return {
    strong: translate(request.outcome ? OUTCOME_KEYS[request.outcome] : "dsr.opening.closed"),
    calm: [
      request.answeredLate ? translate("dsr.opening.late")
        : !request.respondedOn ? translate("dsr.opening.noResponseDate")
          : isWithdrawn ? null : translate("dsr.opening.onTime"),
      request.art19Applicable && request.art19NoticeStatus === "pending" ? translate("dsr.opening.recipients") : null,
    ].filter((sentence) => sentence !== null),
  };
}

/** Where a data subject request stands, true in every state, from what its record holds. */
export function requestOpening(request: DataSubjectRequestDetail): RequestOpening {
  if (isDsrClosed(request)) return closedOpening(request);
  const date = formatInlineDate(request.effectiveDueOn);
  const paused = translate("dsr.opening.paused");
  const need = request.clockPaused ? paused : nextNeed(request);
  if (request.queueState === "overdue") {
    return { strong: translate("dsr.opening.overdue"), calm: [translate("dsr.opening.wasDue", { date }), need].slice(0, WAITING_MAX) };
  }
  if (request.clockPaused) return { strong: paused, calm: [translate("dsr.opening.dueWhilePaused", { date })] };
  return { strong: translate("dsr.opening.due", { date }), calm: [need] };
}
