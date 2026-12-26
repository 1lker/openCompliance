import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import {
  AtSign, Bell, Building2, CalendarClock, CircleAlert, CircleCheck, ClipboardCheck, ClipboardList, DatabaseBackup, FileText, KeyRound,
  ListChecks, Undo2,
  MessageCircleQuestion, MessageCircleReply, Plug, ShieldQuestion, Stamp, UserMinus, UserPlus, UserRoundCheck, type LucideIcon,
} from "lucide-react";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode, Ref } from "react";
import { Actions, ActionLink, ListRow, Rows, RowGoEnd } from "./layout";
import { MarkEmblem } from "./marks/Mark";
import { PersonAvatar } from "./PersonAvatar";
import { WrittenText } from "./WrittenText";
import { UnreadTitle } from "./status/UnreadTitle";
import "./layout/row-facts.css";
import "../inbox/inbox.css";

type Tint = "violet" | "blue" | "teal" | "pink";

/** Each event's glyph, with a tint that names its kind and never a state (DESIGN.md "The look", 9). */
const EVENT_TILES: Record<string, { glyph: LucideIcon; tint?: Tint }> = {
  assignment: { glyph: ClipboardList, tint: "blue" },
  mention: { glyph: AtSign, tint: "blue" },
  comment_reply: { glyph: MessageCircleReply, tint: "blue" },
  requested_task_finished: { glyph: CircleCheck, tint: "blue" },
  retest_ready: { glyph: ClipboardCheck, tint: "blue" },
  finding_reported: { glyph: ClipboardCheck, tint: "blue" },
  access_review_assigned: { glyph: UserRoundCheck, tint: "teal" },
  access_review_overdue: { glyph: UserRoundCheck, tint: "teal" },
  approval_requested: { glyph: Stamp, tint: "violet" },
  policy_approval_requested: { glyph: FileText, tint: "violet" },
  approval_decided: { glyph: CircleCheck, tint: "violet" },
  returned_for_changes: { glyph: Undo2, tint: "violet" },
  policy_acknowledgement_reminder: { glyph: FileText, tint: "teal" },
  offboarding_overdue: { glyph: UserMinus, tint: "pink" },
  new_hire_overdue: { glyph: UserPlus, tint: "pink" },
  vendor_signal_changed: { glyph: Building2, tint: "teal" },
  auditor_follow_up: { glyph: MessageCircleQuestion, tint: "blue" },
  auditor_reply: { glyph: MessageCircleReply, tint: "blue" },
  audit_request_asked: { glyph: MessageCircleQuestion, tint: "blue" },
  audit_requests_added: { glyph: MessageCircleQuestion, tint: "blue" },
  audit_request_answered: { glyph: MessageCircleReply, tint: "blue" },
  audit_request_returned: { glyph: MessageCircleReply, tint: "blue" },
  audit_request_message: { glyph: MessageCircleReply, tint: "blue" },
  audit_completed: { glyph: ClipboardCheck, tint: "blue" },
  trust_center_proof_expiring: { glyph: FileText, tint: "teal" },
  trust_center_proof_expired: { glyph: FileText, tint: "teal" },
  policy_exception_ending: { glyph: FileText, tint: "teal" },
  backup_overdue: { glyph: DatabaseBackup, tint: "teal" },
  auditor_resolved: { glyph: CircleCheck, tint: "blue" },
  engagement_access: { glyph: KeyRound, tint: "pink" },
  work_digest: { glyph: ListChecks, tint: "teal" },
  check_failed: { glyph: CircleAlert },
  connector_attention: { glyph: Plug },
  collection_incomplete: { glyph: Plug },
};

/** The tile of an event this version does not know, by its kind of notification. */
const CATEGORY_TILES: Record<string, { glyph: LucideIcon; tint?: Tint }> = {
  assignments: { glyph: ClipboardList, tint: "blue" },
  approvals: { glyph: Stamp, tint: "violet" },
  due_reminders: { glyph: CalendarClock, tint: "teal" },
  auditor_follow_ups: { glyph: ShieldQuestion, tint: "blue" },
  failed_checks: { glyph: CircleAlert },
  connector_health: { glyph: Plug },
  engagement_access: { glyph: KeyRound, tint: "pink" },
};

export type InboxTileProps = {
  event: string;
  category: string;
  /** The connector the event is about, whose own logo takes the glyph's place. */
  connector?: string;
};

function InboxTile({ event, category, connector, size = "row" }: InboxTileProps & { size?: "row" | "pane" }) {
  const { glyph: Glyph, tint } = EVENT_TILES[event] ?? CATEGORY_TILES[category] ?? { glyph: Bell };
  return (
    <span className="inbox-tile" data-size={size} aria-hidden="true">
      {connector
        ? <MarkEmblem kind="connector" id={connector} />
        : <span className="oc-kind-tile" data-tint={tint}><Glyph strokeWidth={2} /></span>}
    </span>
  );
}

/** The inbox's rows, newest first. */
export function InboxList({ children, ...label }: { "aria-label": string; children: ReactNode }) {
  return <div className="inbox-list"><Rows {...label}>{children}</Rows></div>;
}

/**
 * One notification: its kind as a tile, the event as the title, the time at the end of the title line, and the kind in
 * words under it. Where no pane reads the notification (`detail`), what follows from the event stands below. An unread row has an accent dot before the tile and a stronger title. A row that stands for several
 * events (`more`) carries the button that lists them; a row listed that way (`isNested`) is one line under its parent.
 */
export function InboxRow({ tile, title, isUnread, unreadLabel, kind, detail, time, href, isCurrent, onActivate, more, isNested, linkRef }: {
  tile: InboxTileProps;
  title: string;
  isUnread: boolean;
  /** What a screen reader hears before an unread title ("New"). */
  unreadLabel: string;
  kind?: string;
  /** What follows from the event, only on a list without a reading pane. */
  detail?: string;
  time: ReactNode;
  href: string;
  isCurrent: boolean;
  onActivate: () => void;
  more?: { label: string; isOpen: boolean; onToggle: () => void };
  isNested?: boolean;
  linkRef?: Ref<HTMLAnchorElement>;
}) {
  return (
    <ListRow
      triggerRef={linkRef}
      href={href}
      isCurrent={isCurrent}
      onActivate={onActivate}
      leading={(
        <span className="inbox-lead" data-nested={isNested || undefined}>
          {isUnread && <span className="oc-unread-dot" aria-hidden="true" />}
          <InboxTile {...tile} />
        </span>
      )}
      title={<UnreadTitle title={title} isUnread={isUnread} label={unreadLabel} />}
      status={<span className="inbox-time">{time}</span>}
      meta={kind}
      body={detail && <Text type="supporting">{detail}</Text>}
      // The slot is there on every row of two lines, so each time stands on its title's line.
      date={(kind || more) && (
        <span className="inbox-more">
          {more && <Button
            label={more.label}
            aria-expanded={more.isOpen}
            variant="ghost"
            size="sm"
            endContent={<Icon icon={more.isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" />}
            onClick={more.onToggle}
          />}
        </span>
      )}
    />
  );
}

/** The notification the reading pane shows: its tile, its title and facts, the one step it asks for, then what it lists. */
export function InboxReading({ labelledBy, tile, title, facts, action, children }: {
  labelledBy: string;
  tile: InboxTileProps;
  title: ReactNode;
  facts: ReactNode;
  action: ReactNode;
  children?: ReactNode;
}) {
  return (
    <article className="inbox-reading" aria-labelledby={labelledBy}>
      <header className="inbox-reading-header">
        <InboxTile {...tile} size="pane" />
        <div className="inbox-reading-title">
          {title}
          <div className="inbox-reading-facts">{facts}</div>
        </div>
      </header>
      <div className="inbox-reading-action">{action}</div>
      {children && <div className="inbox-reading-list">{children}</div>}
    </article>
  );
}

/** One event of the several the reading pane's notification stands for: a link to its record. */
export function InboxReadingRow({ tile, title, href, linkRef }: {
  tile: InboxTileProps;
  title: string;
  href: string;
  linkRef?: Ref<HTMLAnchorElement>;
}) {
  return (
    <ListRow
      triggerRef={linkRef}
      href={href}
      leading={<span className="inbox-lead" data-nested="true"><InboxTile {...tile} /></span>}
      title={title}
      status={<RowGoEnd />}
    />
  );
}

/** Under the first events of a notification that stands for many: the button that lists the rest. `isRow` inside a list. */
export function InboxShowAll({ label, name, isRow, onClick }: {
  label: string;
  /** What it lists, for a screen reader. */
  name: string;
  isRow?: boolean;
  onClick: () => void;
}) {
  const button = <ActionLink label={label} aria-label={`${label}: ${name}`} onClick={onClick} />;
  // The list's keys (J, K, Enter) stop on this row too, and Enter clicks the row itself.
  return isRow ? <li className="inbox-show-all" onClick={(event) => { if (event.target === event.currentTarget) onClick(); }}>{button}</li> : <Actions isFlush>{button}</Actions>;
}

/** What people wrote about the notification's record, oldest first. */
export function InboxMessages({ children, ...label }: { "aria-label": string; children: ReactNode }) {
  return <ul className="inbox-messages" {...label}>{children}</ul>;
}

export function InboxMessage({ name, time, text }: { name: string; time: ReactNode; text: string }) {
  return (
    <li className="inbox-message">
      <div className="inbox-message-by">
        <PersonAvatar name={name} />
        <bdi className="inbox-message-name">{name}</bdi>
        <span className="inbox-time">{time}</span>
      </div>
      <WrittenText as="p">{text}</WrittenText>
    </li>
  );
}
