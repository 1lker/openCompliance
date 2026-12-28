import { formatInlineDate } from "../i18n/policiesRisksChecks";
import { translate } from "../i18n/privacy";
import { personName } from "../ui/Person";
import { effectiveDpiaStatus, isDpiaOutdated, matchingCurrentDpia, type ProcessingActivityDetail } from "./types";

/** The calm half says what else is open; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** What a processing activity's record page says first: what is open, or when it was last reviewed. */
export type ActivityOpening = {
  strong: string;
  calm: string[];
};

/** What the record's DPIA still needs, or null when nothing about it is open. */
function openDpia(detail: ProcessingActivityDetail): string | null {
  const { activity } = detail;
  const dpia = matchingCurrentDpia(detail.latestScreening, detail.latestDpia);
  const status = effectiveDpiaStatus(activity.dpiaStatus, dpia);
  const { waitingDpia } = detail;
  const waits = detail.waitingScreening?.approver
    ?? (waitingDpia && !isDpiaOutdated(waitingDpia, detail.latestScreening) ? waitingDpia.approver : undefined);
  if (waits) return translate("processing.opening.dpiaWaits", { name: personName(waits) });
  if (activity.dpiaScreeningStale) return translate("processing.opening.stale");
  if (status === "unscreened") return translate("processing.opening.unscreened");
  if (status !== "required") return null;
  if (dpia?.decision === "rejected") return translate("processing.opening.dpiaRejected");
  if (dpia?.decision === "consult_authority") return translate("processing.opening.dpiaConsult");
  return translate("processing.opening.dpiaRequired");
}

/** Everything the record leaves open, the most pressing first. Each sentence can also stand alone. */
function openPoints(detail: ProcessingActivityDetail): string[] {
  const { activity } = detail;
  return [
    activity.reviewState === "overdue" && activity.nextReviewDueOn
      ? translate("processing.opening.reviewOverdue", { date: formatInlineDate(activity.nextReviewDueOn) })
      : null,
    openDpia(detail),
    activity.role === "controller" && !activity.legalBasis ? translate("processing.opening.noLegalBasis") : null,
    activity.ownerActive ? null : translate("processing.opening.noOwner"),
    activity.retentionPeriod?.trim() ? null : translate("processing.opening.noRetention"),
    activity.lastReviewedOn || activity.reviewState === "overdue" ? null : translate("processing.opening.neverReviewed"),
  ].filter((sentence) => sentence !== null);
}

/** Where a processing activity stands, true in every state, from what its record holds. */
export function activityOpening(detail: ProcessingActivityDetail): ActivityOpening {
  const { activity } = detail;
  if (activity.status === "retired") {
    return {
      strong: activity.change === "retired"
        ? translate("processing.opening.retiredOn", { date: formatInlineDate(activity.revisedAt) })
        : translate("processing.opening.retired"),
      calm: [],
    };
  }
  const [first, ...others] = openPoints(detail);
  if (first) return { strong: first, calm: others.slice(0, WAITING_MAX) };
  return {
    strong: translate("processing.opening.reviewed", { date: formatInlineDate(activity.lastReviewedOn!) }),
    calm: [translate(activity.dpiaStatus === "completed" ? "processing.opening.dpiaApproved" : "processing.opening.dpiaNotRequired")],
  };
}
