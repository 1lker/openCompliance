import { ListRow, RowGoEnd, Rows } from "../layout/Rows";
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
            status={<RowGoEnd count={section.count} />}
          />
        ))}
      </Rows>
    </PeekBlock>
  );
}
