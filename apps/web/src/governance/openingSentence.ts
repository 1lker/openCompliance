import { formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import type { Revision } from "./api";
import { initialLinks } from "./RelatedFields";

/** The calm half says what waits; more than two reads as a list, which the page below already is. */
const WAITING_MAX = 2;

/** The levels a team gives an AI system that needs people to watch over it. */
const WATCHED_LEVELS = ["high", "unacceptable"];

/** What an obligation's or an AI system's page says first: where it stands, then what waits or is missing. */
export type GovernanceOpening = {
  strong: string;
  calm: string[];
};

const say = (key: string, values: Record<string, string> = {}) => translate(`registers.opening.${key}`, values);

const SYSTEM_STATUS_KEYS: Record<string, string> = { planned: "planned", in_development: "inDevelopment", in_use: "inUse" };

/** A record shared with an auditor comes without its links, so the page never says there that one is missing. */
export function governanceOpening(record: Revision, isShared: boolean): GovernanceOpening {
  const { details, kind } = record;
  const isObligation = kind === "obligation";
  if (!details) return { strong: say(isObligation ? "noStatusObligation" : "noStatusSystem"), calm: [] };
  if (details.status === "retired") return { strong: say(isObligation ? "retiredObligation" : "retiredSystem"), calm: [] };

  const { nextReview } = details;
  const review = nextReview ? say("nextReview", { date: formatInlineDate(nextReview) }) : say("noReview");
  if (details.status === "not_applicable") {
    return { strong: say("notApplicable"), calm: details.exclusionReason?.trim() ? [review] : [say("noReason"), review] };
  }

  const hasNoControl = isObligation && !isShared && initialLinks(record).controls.length === 0;
  const gaps = isObligation ? [] : [
    record.riskCategory === "not_assessed" ? say("notAssessed") : null,
    WATCHED_LEVELS.includes(record.riskCategory ?? "") && !details.oversight?.trim() ? say("noOversight") : null,
  ].filter((sentence) => sentence !== null);

  if (record.reviewState === "overdue" && nextReview) {
    return {
      strong: say(isObligation ? "reviewLateObligation" : "reviewLateSystem"),
      calm: [say("wasDue", { date: formatInlineDate(nextReview) }), ...(hasNoControl ? [say("noControlEither")] : gaps)].slice(0, WAITING_MAX),
    };
  }
  if (hasNoControl) return { strong: say("noControl"), calm: [review] };
  return {
    strong: say(isObligation ? "activeObligation" : SYSTEM_STATUS_KEYS[details.status] ?? "noStatusSystem"),
    calm: [...gaps, review].slice(0, WAITING_MAX),
  };
}
