import { i18n } from "../i18n";
import { inlineCount, translate } from "../i18n/auditEngagements";
import { formatDate } from "../ui/format";
import { dayBefore } from "./helpers";
import { daysBetween } from "./phasesTransport";
import type { AuditEngagement } from "./types";

/** Something that waits, by the plural family of `counts` it is named with. */
export type WaitingCount = { kind: "request" | "followUp" | "item" | "redactedCopy"; count: number };

export type EngagementFacts = {
  engagement: Pick<AuditEngagement, "state" | "revokedAt" | "completedAt" | "accessStartsOn" | "periodState" | "periodUntil" | "asOfOn">;
  isOperator: boolean;
  reviewers: number;
  /** Everything selected for the audit team that is counted. */
  items: number;
  /** The requests of a draft, which go out to the audit team with the release. */
  requestsToRelease: number;
  hasRecords: boolean;
  missingRedactions: number;
  /** What the audit team decided so far; absent when nothing is there to review or the reader may not see it. */
  review?: { accepted: number; flagged: number; waiting: number; total: number };
  /** What each side still has to do, the reader's own first. */
  waitsForReader: readonly WaitingCount[];
  waitsForOthers: readonly WaitingCount[];
  /** False when the requests or the plan could not be read, so the sentence never says that nothing waits. */
  isComplete: boolean;
  latePhase?: { name: string; days: number };
  /** The server's day. */
  today?: string;
};

type Sentence = { lead: string; rest?: string };

const say = (key: string, count: number, values?: Record<string, string>) =>
  translate(`outcome.${key}`, { count, value: inlineCount(count), ...values });

const joined = (items: string[]) => new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(items);

function waiting(key: string, counts: readonly WaitingCount[]): string | undefined {
  const open = counts.filter(({ count }) => count > 0);
  if (open.length === 0) return undefined;
  const items = joined(open.map(({ kind, count }) => translate(`counts.${kind}`, { count, value: inlineCount(count) })));
  return say(key, open.reduce((sum, { count }) => sum + count, 0), { items });
}

/**
 * Where the engagement stands and what it waits for, in one or two sentences, from what the reader may see. The first
 * state that applies speaks: a closed record, then what stops a release or access, then a late phase, then the work.
 * It counts work and dates and never judges the audit.
 */
export function engagementSentence(facts: EngagementFacts): Sentence {
  const { engagement, isOperator, reviewers, items, review, latePhase, today } = facts;
  const reviewed = review && say("reviewed", review.total, { done: inlineCount(review.total - review.waiting), total: inlineCount(review.total) });
  const inPlace = joined([
    reviewers > 0 && translate("counts.reviewer", { count: reviewers, value: inlineCount(reviewers) }),
    items > 0 && translate("counts.item", { count: items, value: inlineCount(items) }),
    facts.requestsToRelease > 0 && translate("counts.request", { count: facts.requestsToRelease, value: inlineCount(facts.requestsToRelease) }),
  ].filter((text): text is string => Boolean(text)));
  const ready = inPlace ? say("inPlace", reviewers + items + facts.requestsToRelease, { items: inPlace }) : undefined;

  if (engagement.revokedAt) return { lead: translate("outcome.revoked"), rest: translate("outcome.readOnly") };
  if (engagement.completedAt || engagement.state === "completed") {
    return {
      lead: engagement.completedAt
        ? translate("outcome.closedOn", { date: formatDate(engagement.completedAt) })
        : translate("outcome.closed"),
      rest: review
        ? say(review.flagged > 0 ? "acceptedAndFlagged" : "accepted", review.total, {
          accepted: inlineCount(review.accepted), total: inlineCount(review.total), flagged: inlineCount(review.flagged),
        })
        : translate("outcome.readOnly"),
    };
  }
  if (engagement.state === "draft") {
    const missing = [
      reviewers === 0 && translate("outcome.needsReviewer"),
      !facts.hasRecords && translate("outcome.needsRecords"),
      facts.missingRedactions > 0 && translate("outcome.needsRedactions"),
    ].filter((text): text is string => Boolean(text));
    return missing.length > 0
      ? { lead: translate("outcome.notReleased"), rest: translate("outcome.needs", { items: joined(missing) }) }
      : { lead: translate("outcome.readyToRelease"), rest: ready };
  }
  if (engagement.state === "access_scheduled" && engagement.accessStartsOn) {
    return { lead: translate("outcome.accessStarts", { date: formatDate(engagement.accessStartsOn) }), rest: ready };
  }
  if (engagement.state === "access_ended") {
    return {
      lead: translate("outcome.accessEnded"),
      rest: review && review.waiting > 0 ? say("notReviewed", review.waiting) : reviewed,
    };
  }
  const forReader = waiting("waitsForYou", facts.waitsForReader);
  const forOthers = waiting(isOperator ? "waitsForAuditor" : "waitsForOrganization", facts.waitsForOthers);
  if (latePhase) {
    return { lead: say("phaseLate", latePhase.days, { phase: latePhase.name }), rest: forReader ?? forOthers };
  }
  if (isOperator && reviewers === 0) return { lead: translate("outcome.noReviewer"), rest: forReader };
  if (forReader) return { lead: forReader, rest: reviewed ?? forOthers };
  if (forOthers) return reviewed ? { lead: reviewed, rest: forOthers } : { lead: forOthers };
  if (review && review.flagged > 0) return { lead: reviewed!, rest: say("flagged", review.flagged) };
  if (!facts.isComplete) return { lead: reviewed ?? translate("outcome.inReview"), rest: translate("outcome.incomplete") };
  const daysLeft = today && !engagement.asOfOn && engagement.periodState === "in_progress"
    ? daysBetween(today, dayBefore(engagement.periodUntil)) : undefined;
  return {
    lead: translate("outcome.nothingWaits"),
    rest: daysLeft !== undefined && daysLeft > 0 ? say("periodEnds", daysLeft) : reviewed,
  };
}
