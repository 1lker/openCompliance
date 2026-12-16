import { translate } from "../i18n/policiesRisksChecks";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { isControlDate } from "../controls/transport";

/** Today's calendar date in the user's own local time zone, as `YYYY-MM-DD`. */
export function localTodayIso(now = new Date()): ISODateString {
  const year = String(now.getFullYear()).padStart(4, "0");
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}` as ISODateString;
}

/** Today's calendar date in UTC, as `YYYY-MM-DD`. */
export function utcTodayIso(now = new Date()): ISODateString {
  return now.toISOString().slice(0, 10) as ISODateString;
}

/**
 * Converts a picked calendar effective date at the browser-to-server edge for UTC storage:
 * when the user picks their own local today, send UTC today so the revision takes effect
 * immediately in both east-of-UTC and west-of-UTC time zones; any explicit future calendar
 * date is sent verbatim (and never shifted earlier than UTC today).
 */
export function effectiveDateForServer(picked: ISODateString, now = new Date()): ISODateString {
  const localToday = localTodayIso(now);
  const utcToday = utcTodayIso(now);
  if (picked === localToday) {
    return utcToday;
  }
  if (picked > localToday && picked < utcToday) {
    return utcToday;
  }
  return picked;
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
 * Validates `Effective from` and optional `Next review` dates for policy approval against a fresh
 * clock, catching past dates (including stale pre-midnight defaults) and west-of-UTC / east-of-UTC
 * review-date collisions before calling the API.
 */
export function validatePolicyDecisionDates(
  effectiveFrom: ISODateString | undefined,
  nextReviewOn: ISODateString | undefined,
  now = new Date(),
): { effectiveFromError?: string; nextReviewOnError?: string; serverEffective?: ISODateString } {
  if (!effectiveFrom || !isControlDate(effectiveFrom)) {
    return { effectiveFromError: translate("policies.chooseTheDateThisRevisionTakesEffect") };
  }
  if (effectiveFrom < localTodayIso(now)) {
    return { effectiveFromError: translate("policies.chooseTodayOrALaterDate") };
  }
  const serverEffective = effectiveDateForServer(effectiveFrom, now);
  if (nextReviewOn !== undefined) {
    if (!isControlDate(nextReviewOn)) {
      return { nextReviewOnError: translate("policies.invalidNextReview") };
    }
    if (nextReviewOn <= effectiveFrom || nextReviewOn <= serverEffective) {
      return { nextReviewOnError: translate("policies.nextReviewAfterEffectiveDate") };
    }
  }
  return { serverEffective };
}
