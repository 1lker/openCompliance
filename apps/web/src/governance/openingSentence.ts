import { formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import type { Revision } from "./api";
import { lastMeasuredExercise, missedTargets } from "./processTargets";
import { initialLinks } from "./RelatedFields";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** The levels a team gives an AI system that needs people to watch over it. */
const WATCHED_LEVELS = ["high", "unacceptable"];

/**
 * What an obligation's, an AI system's or a process's page says first: what is late or missing, or else the next review. It never says
 * only the status, which the badge beside the title already shows.
 */
export type GovernanceOpening = {
  strong: string;
  calm: string[];
};

/** The sentences that name the record, by its kind. */
const SAID = {
  obligation: { noStatus: "noStatusObligation", retired: "retiredObligation", late: "reviewLateObligation" },
  ai_system: { noStatus: "noStatusSystem", retired: "retiredSystem", late: "reviewLateSystem" },
  process: { noStatus: "noStatusProcess", retired: "retiredProcess", late: "reviewLateProcess" },
} as const;

/** A process's gaps, worst first: a target the last measured exercise missed, a target nobody set, then a recovery never tried. */
function processGaps(record: Revision, isShared: boolean): string[] {
  const { recoveryTimeMinutes: time, recoveryPointMinutes: point } = record.details ?? {};
  const last = lastMeasuredExercise(record);
  const missed = last && missedTargets(record, last);
  return [
    ...(missed?.time ? [say("missedTime")] : []),
    ...(missed?.point ? [say("missedPoint")] : []),
    ...(time == null && point == null ? [say("noTargets")] : time == null ? [say("noTimeTarget")] : point == null ? [say("noPointTarget")] : []),
    ...(!isShared && record.links.length === 0 ? [say("noSystem")] : []),
    ...(!isShared && !record.exercises?.length ? [say("neverExercised")] : []),
  ];
}

const say = (key: string, values: Record<string, string> = {}) => translate(`registers.opening.${key}`, values);

/**
 * A record shared with an auditor comes without its links and without whether its review is late, so the page never says
 * there that a link is missing or that a review still lies ahead.
 */
export function governanceOpening(record: Revision, isShared: boolean): GovernanceOpening {
  const { details, kind } = record;
  const said = SAID[kind];
  if (!details) return { strong: say(said.noStatus), calm: [] };
  if (details.status === "retired") return { strong: say(said.retired), calm: [] };

  const { nextReview } = details;
  const review = nextReview ? say(isShared ? "nextReviewShared" : "nextReview", { date: formatInlineDate(nextReview) }) : say("noReview");
  const gaps = details.status === "not_applicable" ? [details.exclusionReason?.trim() ? null : say("noReason")]
    : kind === "process" ? processGaps(record, isShared)
    : kind === "obligation" ? [!isShared && initialLinks(record).controls.length === 0 ? say("noControl") : null]
      : [
        record.riskCategory === "not_assessed" ? say("notAssessed") : null,
        WATCHED_LEVELS.includes(record.riskCategory ?? "") && !details.oversight?.trim() ? say("noOversight") : null,
      ];
  const isLate = record.reviewState === "overdue" && nextReview;
  const [strong, ...calm] = [
    ...(record.reviewState === "due_today" ? [say("reviewToday")] : []),
    ...(isLate ? [say(said.late), say("wasDue", { date: formatInlineDate(nextReview) })] : []),
    ...gaps.filter((sentence) => sentence !== null),
    // The panel's steps already date a process's next review, so it is said only when nothing waits.
    ...(isLate || record.reviewState === "due_today" || (kind === "process" && nextReview && gaps.some(Boolean)) ? [] : [review]),
  ];
  return { strong: strong ?? review, calm: calm.slice(0, WAITING_MAX) };
}
