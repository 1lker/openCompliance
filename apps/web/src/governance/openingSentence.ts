import { formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import type { Revision } from "./api";
import { initialLinks } from "./RelatedFields";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** The levels a team gives an AI system that needs people to watch over it. */
const WATCHED_LEVELS = ["high", "unacceptable"];

/**
 * What an obligation's or an AI system's page says first: what is late or missing, or else the next review. It never says
 * only the status, which the badge beside the title already shows.
 */
export type GovernanceOpening = {
  strong: string;
  calm: string[];
};

const say = (key: string, values: Record<string, string> = {}) => translate(`registers.opening.${key}`, values);

/**
 * A record shared with an auditor comes without its links and without whether its review is late, so the page never says
 * there that a link is missing or that a review still lies ahead.
 */
export function governanceOpening(record: Revision, isShared: boolean): GovernanceOpening {
  const { details, kind } = record;
  const isObligation = kind === "obligation";
  if (!details) return { strong: say(isObligation ? "noStatusObligation" : "noStatusSystem"), calm: [] };
  if (details.status === "retired") return { strong: say(isObligation ? "retiredObligation" : "retiredSystem"), calm: [] };

  const { nextReview } = details;
  const review = nextReview ? say(isShared ? "nextReviewShared" : "nextReview", { date: formatInlineDate(nextReview) }) : say("noReview");
  const gaps = details.status === "not_applicable" ? [details.exclusionReason?.trim() ? null : say("noReason")]
    : isObligation ? [!isShared && initialLinks(record).controls.length === 0 ? say("noControl") : null]
      : [
        record.riskCategory === "not_assessed" ? say("notAssessed") : null,
        WATCHED_LEVELS.includes(record.riskCategory ?? "") && !details.oversight?.trim() ? say("noOversight") : null,
      ];
  const isLate = record.reviewState === "overdue" && nextReview;
  const [strong, ...calm] = [
    ...(record.reviewState === "due_today" ? [say("reviewToday")] : []),
    ...(isLate ? [say(isObligation ? "reviewLateObligation" : "reviewLateSystem"), say("wasDue", { date: formatInlineDate(nextReview) })] : []),
    ...gaps.filter((sentence) => sentence !== null),
    ...(isLate || record.reviewState === "due_today" ? [] : [review]),
  ];
  return { strong: strong ?? review, calm: calm.slice(0, WAITING_MAX) };
}
