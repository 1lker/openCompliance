import { useTranslation } from "react-i18next";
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
  const { t } = useTranslation("workspace-admin");
  if (items.length === 0) return null;
  return (
    <TightStack>
      <Text type="label">{t("myWork.bulk.willSkip")}</Text>
      <Rows kind="log" aria-label={t("myWork.bulk.skipped")}>
        {items.map((entry) => (
          <ListItem
            key={entry.key}
            label={<Text dir="auto">{entry.title}</Text>}
            description={<Text type="supporting" color="secondary">{entry.reason}</Text>}
          />
        ))}
      </Rows>
    </TightStack>
  );
}
