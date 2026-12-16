import { translate } from "../i18n/controlsFrameworks";
/** How a register names its records in owner-batch wording: `control` / `controls`. */
export type RecordNoun = { one: string; many: string };

/** What a batch changes, in the words of its notice: `that owner` and `change owner`, or `that status` and `change status`. */
export type BatchChange = { already: string; cannot: string };

export const OWNER_CHANGE: BatchChange = { get already() { return translate("thatOwner"); }, get cannot() { return translate("changeOwner"); } };
export const STATUS_CHANGE: BatchChange = { get already() { return translate("thatStatus"); }, get cannot() { return translate("changeStatus"); } };

/** A selected record an owner batch left as it was, and why. */
export type SkippedOwnerItem = { id: string; title: string; reason: "unchanged" | "retired" | "closed" | "ended" };

/** What an owner batch did, for the notice under the register. */
export type SkippedOwnerNotice = { updatedCount: number; skipped: SkippedOwnerItem[] };

/** Matches existing 5-item inline preview cap (`ProwlerFrameworkSuggestionsRegion.tsx:63`, `TestPeek.tsx:36`). */
export const NAMED_SKIPPED_LIMIT = 5;

/** The first titles of a batch's skipped records, and how many more: `A, B, and 3 more`. */
export function namedList(items: readonly { title: string }[]): string {
  const shown = items.slice(0, NAMED_SKIPPED_LIMIT).map((item) => item.title);
  const remaining = items.length - shown.length;
  return remaining > 0 ? translate("label1And2More", { value: shown.join(", "), second: remaining }) : shown.join(", ");
}

export function skippedNoticeTitle(
  { updatedCount, skipped }: SkippedOwnerNotice,
  { one, many }: RecordNoun,
  { already }: BatchChange = OWNER_CHANGE,
): string {
  const count = skipped.length;
  if (updatedCount > 0) return translate("label12LeftUnchanged", { value: count, second: count === 1 ? one : many });
  if (skipped.every((item) => item.reason === "unchanged")) {
    return count === 1 ? translate("label11AlreadyHas2", { value: one, second: already }) : translate("all1Selected2AlreadyHave3", { value: count, second: many, third: already });
  }
  if (skipped.every((item) => item.reason === "retired")) {
    return count === 1 ? translate("label1Retired1WasLeftUnchanged", { value: one }) : translate("all1Selected2AreRetired", { value: count, second: many });
  }
  if (skipped.every((item) => item.reason === "closed")) {
    return count === 1 ? translate("label1Closed1WasLeftUnchanged", { value: one }) : translate("all1Selected2AreClosed", { value: count, second: many });
  }
  if (skipped.every((item) => item.reason === "ended")) {
    return count === 1 ? translate("label1Ended1WasLeftUnchanged", { value: one }) : translate("all1Selected2HaveEnded", { value: count, second: many });
  }
  return translate("all1Selected2WereLeftUnchanged", { value: count, second: many });
}

export function skippedNoticeDescription(
  skipped: readonly SkippedOwnerItem[],
  { many }: RecordNoun,
  { already, cannot }: BatchChange = OWNER_CHANGE,
): string {
  const unchanged = skipped.filter((item) => item.reason === "unchanged");
  const retired = skipped.filter((item) => item.reason === "retired");
  const closed = skipped.filter((item) => item.reason === "closed");
  const ended = skipped.filter((item) => item.reason === "ended");
  const parts: string[] = [];
  if (unchanged.length > 0) parts.push(translate("alreadyHad12", { value: already, second: namedList(unchanged) }));
  if (retired.length > 0) parts.push(translate("retired1Cannot23", { value: many, second: cannot, third: namedList(retired) }));
  if (closed.length > 0) parts.push(translate("closed1Cannot23", { value: many, second: cannot, third: namedList(closed) }));
  if (ended.length > 0) parts.push(translate("ended1Cannot2ReopenThemFirst3", { value: many, second: cannot, third: namedList(ended) }));
  return parts.join(" ");
}
