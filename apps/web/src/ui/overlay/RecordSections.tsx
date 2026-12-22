import { Icon } from "@astryxdesign/core/Icon";
import type { OcIconName } from "../icons";
import "../layout/row-facts.css";
import { ListRow, RowGoEnd, Rows } from "../layout/Rows";
import { PeekBlock } from "./PeekBlock";
import { translate as commonText } from "../../i18n/common";

export type RecordSection = {
  /** The record tab's own label ("Evidence"). */
  label: string;
  /** The record page opened at that tab. */
  href: string;
  /** The part's icon, on a soft tile before its name. */
  icon?: OcIconName;
  /** How many items the tab holds, when the record counts them; a string is a count already written out ("50+"). */
  count?: number | string;
};

/**
 * A peek's "Record sections" block: one quiet row per tab of the full record, the tab's name in
 * primary ink (never underlined or coloured) with its count and a trailing chevron in the end slot,
 * the whole row a link. The chevron says the row goes somewhere: a bare name reads as a label.
 */
export function RecordSections({
  label,
  sections,
  title = commonText("record.sections"),
}: {
  label: string;
  sections: readonly RecordSection[];
  /** The block's heading, when the screen has it translated. */
  title?: string;
}) {
  return (
    <PeekBlock title={title}>
      <Rows aria-label={label}>
        {sections.map((section) => (
          <ListRow
            key={section.href}
            leading={section.icon && <span className="oc-section-tile" aria-hidden="true"><Icon icon={section.icon} size="sm" color="inherit" /></span>}
            title={section.label}
            href={section.href}
            status={<RowGoEnd count={section.count} />}
          />
        ))}
      </Rows>
    </PeekBlock>
  );
}
