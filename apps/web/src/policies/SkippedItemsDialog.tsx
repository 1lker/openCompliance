import { ListItem } from "@astryxdesign/core/List";
import type { RefObject } from "react";
import { Rows } from "../ui/layout";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { WrittenText } from "../ui/WrittenText";

/** One policy or file a batch left as it was, with the one-line reason. */
export type SkippedItem = { key: string; name: string; reason: string };
export type SkippedItems = { title: string; items: SkippedItem[] };

/** `1 policy` or `3 policies`. */
export function policyCount(count: number): string {
  return count === 1 ? "1 policy" : `${count} policies`;
}

/** A batch's toast: `Approved 3 policies`, or `Approved 1 policy, skipped 1` when some were left as they were. */
export function batchMessage(done: string, skipped: number): string {
  return skipped > 0 ? `${done}, skipped ${skipped}` : done;
}

/** The read-only list a batch toast's "Show skipped" opens: each policy or file it skipped, and why. */
export default function SkippedItemsDialog({
  skipped,
  onClose,
  returnFocusFallbackRef,
}: {
  skipped: SkippedItems;
  onClose: () => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  return (
    <InfoDialog title={skipped.title} onClose={onClose} returnFocusFallbackRef={returnFocusFallbackRef}>
      <Rows kind="records" aria-label={skipped.title}>
        {skipped.items.map((item) => (
          <ListItem
            key={item.key}
            label={<WrittenText as="span" type="label" weight="semibold">{item.name}</WrittenText>}
            description={item.reason}
          />
        ))}
      </Rows>
    </InfoDialog>
  );
}
