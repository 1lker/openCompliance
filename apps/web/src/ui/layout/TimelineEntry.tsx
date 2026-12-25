import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";
import "../icons";
import { Facts } from "./Facts";
import { InlineFacts, InlineRow } from "./InlineFacts";
import { TightStack } from "./TextHelpers";
import { translate as commonText } from "../../i18n/common";
import { formatCount } from "../format";
import "./timeline.css";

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

/** What an event means for the record: it settled something, asks for care, or went against it. Most say nothing. */
export type TimelineTone = "success" | "warning" | "error";

export type TimelineEntryProps = {
  /** The sign of what happened, in the entry's round mark: a pencil for a change, a clock for a date. */
  icon: OcIconName;
  tone?: TimelineTone;
  /** What happened: `Revision 3`, `Approved`, `Reopened`. */
  title: ReactNode;
  /**
   * Makes the title a heading at this outline level, for a history whose entries are the page's sections, such as a
   * vendor's. It keeps the entry's look; left out, the title is plain text.
   */
  headingLevel?: 2 | 3;
  /** A status mark beside the title (the state after the event). */
  status?: ReactNode;
  /** When it happened. */
  at: ReactNode;
  /** Who did it, then at most one more fact. Empty items are left out, so an automatic event names nobody. */
  by?: readonly ReactNode[];
  /** One quiet action under the entry's text, such as `Inspect snapshot`. */
  actions?: ReactNode;
  /** Only the fields this revision changed. */
  changes?: readonly TimelineChange[];
  /** Said when the entry compared its revision with the one before and nothing it shows changed. */
  noChanges?: string;
  /** The entry's body: a reason, a note, decisions about it. */
  children?: ReactNode;
  /** The whole revision, behind `Show full revision`. */
  full?: ReactNode;
  /** The revision's number, which the toggle names (`Show full revision 2`), so no two in a history read the same. */
  revision?: number;
  /** The toggle's text where what opens is not a revision. */
  fullLabel?: string;
};

/** A record's history, newest first: one `TimelineEntry` per event, on one rail. */
export function Timeline({ "aria-label": ariaLabel, "aria-labelledby": ariaLabelledby, children }: {
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
}) {
  return <ol className="oc-timeline" aria-label={ariaLabel} aria-labelledby={ariaLabelledby}>{children}</ol>;
}

/**
 * One event of a `Timeline` (DESIGN.md, Histories and texts): its sign on the rail, its name with the state after it,
 * who did it and when at the end of that line, then the fields that changed, its text, and the rest of the revision
 * behind a closed `Show full revision`. Every history draws its events with it, so they read the same on every record.
 */
export function TimelineEntry({
  icon,
  tone,
  title,
  headingLevel,
  status,
  at,
  by = [],
  actions,
  changes,
  noChanges,
  children,
  full,
  revision,
  fullLabel = revision === undefined
    ? commonText("timeline.showFull")
    : commonText("timeline.showFullNumbered", { number: formatCount(revision) }),
}: TimelineEntryProps) {
  return (
    <li>
      <span className="oc-timeline-mark" data-tone={tone}><Icon icon={icon} size="sm" color="inherit" /></span>
      <div className="oc-timeline-entry">
        <div className="oc-timeline-head">
          <span className="oc-timeline-name">
            {headingLevel
              ? <Text as="h3" aria-level={headingLevel} weight="semibold">{title}</Text>
              : <Text weight="semibold">{title}</Text>}
            {status}
          </span>
          <InlineFacts items={[...by, <span key="at" className="oc-timeline-time">{at}</span>]} />
        </div>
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
        {actions && <div className="oc-timeline-actions">{actions}</div>}
        {full && (
          <Collapsible defaultIsOpen={false} trigger={<Text as="span">{fullLabel}</Text>}>
            {full}
          </Collapsible>
        )}
      </div>
    </li>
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
