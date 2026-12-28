import { Button } from "@astryxdesign/core/Button";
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
  /** Opens what the event belongs to, such as a thread: the title becomes a button named `activateLabel`. */
  onActivate?: () => void;
  activateLabel?: string;
  /**
   * Makes the title a heading at this outline level, for a history whose entries are the page's sections, such as a
   * vendor's. It keeps the entry's look; left out, the title is plain text.
   */
  headingLevel?: 2 | 3;
  /** Beside the title: the state after the event, or in a log what the event was about. Under it where both do not fit. */
  status?: ReactNode;
  /** When it happened. */
  at: ReactNode;
  /** Who did it, then at most one more fact. Empty items are left out, so an automatic event names nobody. */
  by?: readonly ReactNode[];
  /** The entry's `…` menu, at the end of its first line. */
  menu?: ReactNode;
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
export function Timeline({ kind = "record", "aria-label": ariaLabel, "aria-labelledby": ariaLabelledby, "aria-busy": ariaBusy, children }: {
  /** `log` stands closer, for a long log of short events, such as the Activity log. */
  kind?: "record" | "log";
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-busy"?: boolean;
  children?: ReactNode;
}) {
  return <ol className="oc-timeline" data-kind={kind} aria-label={ariaLabel} aria-labelledby={ariaLabelledby} aria-busy={ariaBusy}>{children}</ol>;
}

/**
 * One event of a `Timeline` (DESIGN.md, Histories and texts): its sign on the rail, its name with the state after it,
 * who did it and when at the end of that line, then the fields that changed, its text, and the rest of the revision
 * behind a closed `Show full revision`. Every history draws its events with it, so they read the same on every record.
 */
export function TimelineEntry({
  icon,
  tone,
  title: name,
  onActivate,
  activateLabel,
  headingLevel,
  status,
  at,
  by = [],
  menu,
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
  const title = onActivate && activateLabel
    ? <Button label={activateLabel} variant="ghost" className="oc-row-trigger" onClick={onActivate}>{name}</Button>
    : name;
  return (
    <li>
      <span className="oc-timeline-mark" data-tone={tone}><Icon icon={icon} size="sm" color="inherit" /></span>
      <div className="oc-timeline-entry">
        <div className="oc-timeline-head" data-has-menu={menu ? "" : undefined}>
          <span className="oc-timeline-name">
            {headingLevel
              ? <Text as="h3" aria-level={headingLevel} weight="semibold">{title}</Text>
              : <Text weight="semibold">{title}</Text>}
            {status}
          </span>
          <InlineFacts items={[...by, <span key="at" className="oc-timeline-time">{at}</span>]} />
          {menu && <span className="oc-timeline-menu">{menu}</span>}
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
          <FullRevision label={fullLabel}>{full}</FullRevision>
        )}
      </div>
    </li>
  );
}

/** One revision's complete content behind the button that unfolds it, for a history that lists only what changed. */
export function FullRevision({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <Collapsible defaultIsOpen={false} trigger={<Text as="span">{label}</Text>}>
      <div className="oc-timeline-full">{children}</div>
    </Collapsible>
  );
}

function ChangeValue({ change }: { change: TimelineChange }) {
  if (change.before === undefined) return <>{change.after}</>;
  if (change.isProse) {
    return (
      <TightStack>
        <div className="oc-timeline-change">
          <Text type="supporting" color="secondary">{commonText("timeline.was")}</Text>
          <div className="oc-timeline-value">{change.before}</div>
        </div>
        <div className="oc-timeline-change">
          <Text type="supporting" color="secondary">{commonText("timeline.now")}</Text>
          <div className="oc-timeline-value">{change.after}</div>
        </div>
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
