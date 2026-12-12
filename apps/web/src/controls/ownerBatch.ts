/** How a register names its records in owner-batch wording: `control` / `controls`. */
export type RecordNoun = { one: string; many: string };

/** A selected record an owner batch left as it was, and why. */
export type SkippedOwnerItem = { id: string; title: string; reason: "unchanged" | "retired" | "closed" };

/** What an owner batch did, for the notice under the register. */
export type SkippedOwnerNotice = { updatedCount: number; skipped: SkippedOwnerItem[] };

/** Matches existing 5-item inline preview cap (`ProwlerFrameworkSuggestionsRegion.tsx:63`, `TestPeek.tsx:36`). */
export const NAMED_SKIPPED_LIMIT = 5;

function namedList(items: readonly SkippedOwnerItem[]): string {
  const shown = items.slice(0, NAMED_SKIPPED_LIMIT).map((item) => item.title);
  const remaining = items.length - shown.length;
  return remaining > 0 ? `${shown.join(", ")}, and ${remaining} more` : shown.join(", ");
}

export function skippedNoticeTitle({ updatedCount, skipped }: SkippedOwnerNotice, { one, many }: RecordNoun): string {
  const count = skipped.length;
  if (updatedCount > 0) return `${count} ${count === 1 ? one : many} left unchanged`;
  if (skipped.every((item) => item.reason === "unchanged")) {
    return count === 1 ? `1 ${one} already has that owner` : `All ${count} selected ${many} already have that owner`;
  }
  if (skipped.every((item) => item.reason === "retired")) {
    return count === 1 ? `1 retired ${one} was left unchanged` : `All ${count} selected ${many} are retired`;
  }
  if (skipped.every((item) => item.reason === "closed")) {
    return count === 1 ? `1 closed ${one} was left unchanged` : `All ${count} selected ${many} are closed`;
  }
  return `All ${count} selected ${many} were left unchanged`;
}

export function skippedNoticeDescription(skipped: readonly SkippedOwnerItem[], { many }: RecordNoun): string {
  const unchanged = skipped.filter((item) => item.reason === "unchanged");
  const retired = skipped.filter((item) => item.reason === "retired");
  const closed = skipped.filter((item) => item.reason === "closed");
  const parts: string[] = [];
  if (unchanged.length > 0) parts.push(`Already had that owner: ${namedList(unchanged)}.`);
  if (retired.length > 0) parts.push(`Retired ${many} cannot change owner: ${namedList(retired)}.`);
  if (closed.length > 0) parts.push(`Closed ${many} cannot change owner: ${namedList(closed)}.`);
  return parts.join(" ");
}
