import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../DateText";
import { formatLateness } from "../format";
import { formOf, StatusMark, UNKNOWN_STATUS, type StatusTextSize } from "./StatusMark";
import "../ui.css";

/** The server computes the state against its clock; the web only renders it. */
export type TimeState =
  | "none"
  | "due_today"
  | "due_soon"
  | "waiting"
  | "overdue"
  | "expiring"
  | "expired"
  | "stale"
  | "period_ended"
  | "in_period"
  | "outside_period";

export const DEFAULT_NO_DATE_TEXT = "No due date";

type PlainTimeState = "due_soon" | "waiting" | "expiring" | "period_ended" | "in_period";

const lead = (prefix: string | undefined) => (prefix ? `${prefix} ` : "");

const PLAIN_TIME_PARTS: Record<PlainTimeState, (date: ReactNode, prefix: string | undefined) => ReactNode[]> = {
  due_soon: (date) => [<>Due {date}</>],
  waiting: (date) => [<>Waiting since {date}</>],
  expiring: (date) => [<>Expires {date}</>],
  period_ended: (date) => [<>Period ended {date}</>],
  in_period: (date, prefix) => [<>{lead(prefix)}{date}</>, "in period"],
};

function DueParts({ parts }: { parts: readonly ReactNode[] }) {
  return (
    <span className="oc-facts-line">
      {parts.map((part, index) => (
        <span key={index} className="oc-fact">
          {index > 0 && <span className="oc-fact-mark" aria-hidden="true">{" · "}</span>}
          {part}
        </span>
      ))}
    </span>
  );
}

/**
 * A governing date with its time state: missed states render the state word as a warning badge
 * beside the date (`Overdue · due 28 Nov 2026`); plain dates and upcoming schedules stay plain
 * text with a clock rather than badges. A date that is today reads "Due today" and keeps the date in its
 * `<time>`. `asOf` is the server's clock; with it an overdue item also says how far behind.
 */
export function DueText({
  date,
  state,
  prefix,
  asOf,
  noDateText = DEFAULT_NO_DATE_TEXT,
  size = "body",
}: {
  date: string | null;
  state: TimeState;
  prefix?: string;
  asOf?: string;
  noDateText?: string;
  size?: StatusTextSize;
}) {
  if (!date) return <Text type={size} color="secondary">{noDateText}</Text>;
  const dateNode = <DateText value={date} />;
  if (state === "none") {
    return (
      <StatusMark
        form="plain"
        appearance="plain"
        icon="clock"
        label={<>{lead(prefix)}{dateNode}</>}
        size={size}
      />
    );
  }
  if (state === "due_today") {
    return (
      <StatusMark
        form="plain"
        appearance="plain"
        icon="clock"
        label={<time dateTime={date}>Due today</time>}
        size={size}
      />
    );
  }
  if (state === "overdue") {
    const lateness = asOf ? formatLateness(date, asOf) : null;
    return (
      <StatusMark
        form="attention"
        label="Overdue"
        detail={[<>due {dateNode}</>, lateness]}
        size={size}
      />
    );
  }
  if (state === "stale") {
    return (
      <StatusMark
        form="attention"
        label="Stale"
        detail={<>collected {dateNode}</>}
        size={size}
      />
    );
  }
  if (state === "expired") {
    return (
      <StatusMark
        form="attention"
        label="Expired"
        detail={dateNode}
        detailSeparator="space"
        size={size}
      />
    );
  }
  if (state === "outside_period") {
    return (
      <HStack as="span" vAlign="center" wrap="wrap" className="oc-status-text oc-facts-line">
        <Text type={size} color="secondary" className="oc-fact">
          {lead(prefix)}{dateNode}
        </Text>
        <span className="oc-fact">
          <span className="oc-fact-mark" aria-hidden="true">{" · "}</span>
          <StatusMark form="attention" label="outside period" size={size} />
        </span>
      </HStack>
    );
  }
  const plainParts = formOf<(date: ReactNode, prefix: string | undefined) => ReactNode[], null>(
    PLAIN_TIME_PARTS,
    state,
    null,
  );
  if (!plainParts) return <StatusMark {...UNKNOWN_STATUS} size={size} />;
  const items = plainParts(dateNode, prefix);
  const label = items.length > 1 ? <DueParts parts={items} /> : items[0];
  return <StatusMark form="plain" appearance="plain" icon="clock" label={label} size={size} />;
}

/** A time fact shown without its date: a period not started yet, or a period answer that is missing. */
export type TimeNote =
  | "period_not_started"
  | "checking_period"
  | "period_check_failed"
  | "period_unavailable"
  | "refused_on_submit";

type NoteForm = { label: string; form: "plain" | "attention"; clock?: boolean };

const TIME_NOTES: Record<TimeNote, NoteForm> = {
  period_not_started: { label: "Period not started", form: "plain", clock: true },
  checking_period: { label: "Checking period", form: "plain" },
  period_check_failed: { label: "Period check failed", form: "attention" },
  period_unavailable: { label: UNKNOWN_STATUS.label, form: "plain" },
  refused_on_submit: { label: "Refused on submit", form: "attention" },
};

export function TimeNoteText({ note }: { note: TimeNote }) {
  const { label, form, clock }: NoteForm = formOf(TIME_NOTES, note);
  return form === "plain"
    ? <StatusMark form="plain" icon={clock ? "clock" : undefined} label={label} />
    : <StatusMark form="attention" label={label} />;
}
