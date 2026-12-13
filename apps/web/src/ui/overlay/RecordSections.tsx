import { Text } from "@astryxdesign/core/Text";
import { ListRow, Rows } from "../layout/Rows";
import { PeekBlock } from "./PeekBlock";

export type RecordSection = {
  /** The record tab's own label ("Evidence"). */
  label: string;
  /** The record page opened at that tab. */
  href: string;
  /** How many items the tab holds, when the record counts them. */
  count?: number;
};

/**
 * A peek's "Record sections" block: one quiet row per tab of the full record, the tab's name in
 * primary ink (never underlined or coloured) with its count in the end slot, the whole row a link.
 */
export function RecordSections({ label, sections }: { label: string; sections: readonly RecordSection[] }) {
  return (
    <PeekBlock title="Record sections">
      <Rows aria-label={label}>
        {sections.map((section) => (
          <ListRow
            key={section.href}
            title={section.label}
            href={section.href}
            status={section.count !== undefined
              ? <Text type="supporting" color="secondary" hasTabularNumbers>{section.count}</Text>
              : undefined}
          />
        ))}
      </Rows>
    </PeekBlock>
  );
}
