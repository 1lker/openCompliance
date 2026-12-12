import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { Rows, TightStack } from "../ui/layout";

export type BulkSkippedEntry = {
  key: string;
  title: string;
  reason: string;
};

/**
 * Names each selected work item that a bulk action will skip, with the reason it stays unchanged.
 */
export function BulkSkippedList({ items }: { items: readonly BulkSkippedEntry[] }) {
  if (items.length === 0) return null;
  return (
    <TightStack>
      <Text type="supporting" color="secondary">Will be skipped</Text>
      <Rows kind="log" aria-label="Skipped items">
        {items.map((entry) => (
          <ListItem
            key={entry.key}
            label={entry.title}
            description={<Text type="supporting" color="secondary">{entry.reason}</Text>}
          />
        ))}
      </Rows>
    </TightStack>
  );
}
