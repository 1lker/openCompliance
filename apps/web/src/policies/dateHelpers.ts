import { translate } from "../i18n/policiesRisksChecks";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { isControlDate } from "../controls/transport";

/** Today's calendar date in UTC, as `YYYY-MM-DD`. */
export function utcTodayIso(now = new Date()): ISODateString {
  return now.toISOString().slice(0, 10) as ISODateString;
}

/**
 * Default UTC lookup dates for `PolicyHistory` (`On date` and `In period`), matching the server's
 * UTC `effectiveFrom` so `fromDate <= toDate` holds in every time zone and an in-force policy
 * matches today's default `On date` lookup.
 */
export function defaultPolicyHistoryDates(
  effectiveFrom: string | null,
  now = new Date(),
): { asOfDate: ISODateString; fromDate: ISODateString; toDate: ISODateString } {
  const today = utcTodayIso(now);
  const effective = effectiveFrom && isControlDate(effectiveFrom) ? (effectiveFrom as ISODateString) : null;
  const end = effective && effective > today ? effective : today;
  const start = effective ?? end;
  return { asOfDate: end, fromDate: start, toDate: end };
}

/**
 * Validates `Effective from` and optional `Next review` dates for policy approval against a fresh clock, catching past
 * dates (including a default that was today when the form opened). Both are UTC days, as the server compares them and
 * as their fields say, so the day on screen is the day that is saved.
 */
export function validatePolicyDecisionDates(
  effectiveFrom: ISODateString | undefined,
  nextReviewOn: ISODateString | undefined,
  now = new Date(),
): { effectiveFromError?: string; nextReviewOnError?: string } {
  if (!effectiveFrom || !isControlDate(effectiveFrom)) {
    return { effectiveFromError: translate("policies.chooseTheDateThisRevisionTakesEffect") };
  }
  if (effectiveFrom < utcTodayIso(now)) {
    return { effectiveFromError: translate("policies.chooseTodayOrALaterDate") };
  }
  if (nextReviewOn !== undefined) {
    if (!isControlDate(nextReviewOn)) {
      return { nextReviewOnError: translate("policies.invalidNextReview") };
    }
    if (nextReviewOn <= effectiveFrom) {
      return { nextReviewOnError: translate("policies.nextReviewAfterEffectiveDate") };
    }
  }
  return {};
}
