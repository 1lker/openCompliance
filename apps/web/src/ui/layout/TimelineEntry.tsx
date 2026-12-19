import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { Facts } from "./Facts";
import { InlineFacts, InlineRow } from "./InlineFacts";
import { ContentStack, TightStack } from "./TextHelpers";
import { translate as commonText } from "../../i18n/common";

/** One changed field of a revision, with its old and new value. */
export type TimelineChange = {
  key: string;
  label: string;
  /** The value before this revision. Left out for a fact that only has a value now, such as a reason. */
  before?: ReactNode;
  after: ReactNode;
  /** Long text: the old and new values take a line each, after `Was` and `Now`, instead of one `old → new` line. */
  isProse?: boolean;
};

export type TimelineEntryProps = {
  /** The entry's title: `Revision 3`, `Revision 3 · Reopened`, or an outcome. */
  title: ReactNode;
  /**
   * Makes the title a heading at this outline level, for a history whose entries are the page's sections, such as a
   * vendor's. It keeps the entry's look; left out, the title is plain text.
   */
  headingLevel?: 2 | 3;
  /** A status mark beside the title (the outcome's state). */
  /** One quiet action at the end of the title row, such as `Inspect snapshot`. */
  actions?: ReactNode;
  status?: ReactNode;
  /** One supporting line: who, then when, then at most one more fact. Empty items are left out. */
  meta: readonly ReactNode[];
  /**
   * The supporting line follows the title on its line, as in an activity feed (`Approved  ilker · 19 Dec`), for a
   * short step title; it wraps under the title when the line is too narrow.
   */
  isMetaInline?: boolean;
  /** Only the fields this revision changed. */
  changes?: readonly TimelineChange[];
  /** Said when the entry compared its revision with the one before and nothing it shows changed. */
  noChanges?: string;
  /** The entry's body: a reason, a note, decisions about it. */
  children?: ReactNode;
  /** The whole revision, behind `Show full revision`. */
  full?: ReactNode;
  /** The toggle's text when one list holds several entries that need telling apart, such as `Show full revision 2`. */
  fullLabel?: string;
};

/**
 * DESIGN.md 5.1 `layout/TimelineEntry` and pattern 1 History: one entry of a record's history. The title (with its
 * status mark), one supporting line, the fields that changed with their old and new values, the entry's body, and
 * the rest of the revision behind a closed `Show full revision`. Every revision history draws its entries with it,
 * so the same kind of entry reads the same on every record. A node marks each entry on the history's rail: in a
 * `DividerRows` the entries hang on one vertical line instead of being split by rules (`ui.css`, "Timeline").
 */
export function TimelineEntry({
  title,
  headingLevel,
  status,
  actions,
  meta,
  isMetaInline = false,
  changes,
  noChanges,
  children,
  full,
  fullLabel = commonText("timeline.showFull"),
}: TimelineEntryProps) {
  const heading = headingLevel
    ? <Text as="h3" aria-level={headingLevel} weight="semibold">{title}</Text>
    : <Text weight="semibold">{title}</Text>;
  if (isMetaInline) {
    return (
      <div className="oc-timeline-entry" data-meta-inline="">
        <ContentStack>
          <InlineRow vAlign="center"><span className="oc-timeline-step">{heading}</span><InlineFacts items={meta} /></InlineRow>
          {children}
        </ContentStack>
      </div>
    );
  }
  return (
    <div className="oc-timeline-entry">
      <ContentStack>
        <TightStack>
          {actions ? (
            <InlineRow justify="between" vAlign="start">
              {status ? <InlineRow>{heading}{status}</InlineRow> : heading}
              {actions}
            </InlineRow>
          ) : status ? <InlineRow>{heading}{status}</InlineRow> : heading}
          <InlineFacts items={meta} />
        </TightStack>
        {changes && changes.length > 0 ? (
          <Facts placement="peek" aria-label={commonText("timeline.changedFields")}>
            {changes.map((change) => (
              <MetadataListItem key={change.key} label={change.label}>
                <ChangeValue change={change} />
              </MetadataListItem>
            ))}
          </Facts>
        ) : noChanges ? (
          <Text as="p" color="secondary">{noChanges}</Text>
        ) : null}
        {children}
        {full && (
          <Collapsible defaultIsOpen={false} trigger={<Text as="span">{fullLabel}</Text>}>
            {full}
          </Collapsible>
        )}
      </ContentStack>
    </div>
  );
}

function ChangeValue({ change }: { change: TimelineChange }) {
  if (change.before === undefined) return <>{change.after}</>;
  if (change.isProse) {
    return (
      <TightStack>
        <InlineRow wrap="nowrap" fill="end" vAlign="start">
          <Text type="supporting" color="secondary">{commonText("timeline.was")}</Text>
          {change.before}
        </InlineRow>
        <InlineRow wrap="nowrap" fill="end" vAlign="start">
          <Text type="supporting" color="secondary">{commonText("timeline.now")}</Text>
          {change.after}
        </InlineRow>
      </TightStack>
    );
  }
  return (
    <InlineRow vAlign="start">
      {change.before}
      <Text as="span" color="secondary" role="img" aria-label={commonText("timeline.changedTo")}>→</Text>
      {change.after}
    </InlineRow>
  );
}
