import type { ISODateString } from "@astryxdesign/core/Calendar";

/** Today in UTC, the day every deadline of a leaver or a new hire is counted in. */
export function todayUtc(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}
