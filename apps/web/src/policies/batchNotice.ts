import { namedList } from "../controls/ownerBatch";

/** One policy or file a batch left as it was, with why. */
export type SkippedItem = { title: string; reason: string };

/** What the notice under a list says about the items a batch left as they were. */
export type BatchNotice = { title: string; description: string };

/** `1 policy` or `3 policies`. */
export function policyCount(count: number): string {
  return count === 1 ? "1 policy" : `${count} policies`;
}

/**
 * The notice for what a batch skipped, or null when it skipped nothing: `title`, then one sentence for each reason
 * naming the items it applies to, in the order the batch met them.
 */
export function skippedNotice(title: string, skipped: readonly SkippedItem[]): BatchNotice | null {
  if (skipped.length === 0) return null;
  const byReason = new Map<string, SkippedItem[]>();
  for (const item of skipped) byReason.set(item.reason, [...(byReason.get(item.reason) ?? []), item]);
  return { title, description: [...byReason].map(([reason, items]) => `${reason}: ${namedList(items)}.`).join(" ") };
}
