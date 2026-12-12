import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";

export function dateInputFormat(value: ISODateString) {
  return formatDate(value);
}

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
 * date is sent verbatim so the intended calendar day is preserved.
 */
export function effectiveDateForServer(picked: ISODateString, now = new Date()): ISODateString {
  if (picked === localTodayIso(now)) {
    return utcTodayIso(now);
  }
  return picked;
}

export function PolicyDate({ value, missing }: { value: string | null; missing: string }) {
  return value === null ? missing : <DateText value={value} />;
}
