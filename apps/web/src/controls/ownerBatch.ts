/** How a register names its records in owner-batch wording: `control` / `controls`. */
export type RecordNoun = { one: string; many: string };

/** What a batch changes, in the words of its notice: `that owner` and `change owner`, or `that status` and `change status`. */
export type BatchChange = { already: string; cannot: string };

export const OWNER_CHANGE: BatchChange = { already: "that owner", cannot: "change owner" };
export const STATUS_CHANGE: BatchChange = { already: "that status", cannot: "change status" };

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
  return remaining > 0 ? `${shown.join(", ")}, and ${remaining} more` : shown.join(", ");
}

export function skippedNoticeTitle(
  { updatedCount, skipped }: SkippedOwnerNotice,
  { one, many }: RecordNoun,
  { already }: BatchChange = OWNER_CHANGE,
): string {
  const count = skipped.length;
  if (updatedCount > 0) return `${count} ${count === 1 ? one : many} left unchanged`;
  if (skipped.every((item) => item.reason === "unchanged")) {
    return count === 1 ? `1 ${one} already has ${already}` : `All ${count} selected ${many} already have ${already}`;
  }
  if (skipped.every((item) => item.reason === "retired")) {
    return count === 1 ? `1 retired ${one} was left unchanged` : `All ${count} selected ${many} are retired`;
  }
  if (skipped.every((item) => item.reason === "closed")) {
    return count === 1 ? `1 closed ${one} was left unchanged` : `All ${count} selected ${many} are closed`;
  }
  if (skipped.every((item) => item.reason === "ended")) {
    return count === 1 ? `1 ended ${one} was left unchanged` : `All ${count} selected ${many} have ended`;
  }
  return `All ${count} selected ${many} were left unchanged`;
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
  if (unchanged.length > 0) parts.push(`Already had ${already}: ${namedList(unchanged)}.`);
  if (retired.length > 0) parts.push(`Retired ${many} cannot ${cannot}: ${namedList(retired)}.`);
  if (closed.length > 0) parts.push(`Closed ${many} cannot ${cannot}: ${namedList(closed)}.`);
  if (ended.length > 0) parts.push(`Ended ${many} cannot ${cannot}; reopen them first: ${namedList(ended)}.`);
  return parts.join(" ");
}
