import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { ListRow, Rows } from "../layout/Rows";
import { PeekBlock } from "./PeekBlock";
import "../layout/page.css";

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
 * primary ink (never underlined or coloured) with its count and a trailing chevron in the end slot,
 * the whole row a link. The chevron says the row goes somewhere: a bare name reads as a label.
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
            status={(
              <span className="oc-row-go-end">
                {section.count !== undefined && (
                  <Text type="supporting" color="secondary" hasTabularNumbers>{section.count}</Text>
                )}
                <Icon icon="chevronRight" size="sm" color="secondary" />
              </span>
            )}
          />
        ))}
      </Rows>
    </PeekBlock>
  );
}
