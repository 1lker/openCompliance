import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../DateText";
import { formatLateness } from "../format";
import { formOf, StatusMark, UNKNOWN_STATUS, type StatusTextSize } from "./StatusMark";
import "./dueText.css";

/** The server computes the state against its clock; the web only renders it. */
export type TimeState =
  | "none"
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

type TimeForm = {
  form: "plain" | "attention";
  parts: (date: ReactNode, prefix: string | undefined) => ReactNode[];
};

const lead = (prefix: string | undefined) => (prefix ? `${prefix} ` : "");

/** A date that is still ahead or merely recorded is plain with a clock; a missed one asks for attention. */
const TIME_FORMS: Record<Exclude<TimeState, "none">, TimeForm> = {
  due_soon: { form: "plain", parts: (date) => [<>Due {date}</>] },
  waiting: { form: "plain", parts: (date) => [<>Waiting since {date}</>] },
  expiring: { form: "plain", parts: (date) => [<>Expires {date}</>] },
  period_ended: { form: "plain", parts: (date) => [<>Period ended {date}</>] },
  in_period: { form: "plain", parts: (date, prefix) => [<>{lead(prefix)}{date}</>, "in period"] },
  overdue: { form: "attention", parts: (date) => ["Overdue", <>due {date}</>] },
  expired: { form: "attention", parts: (date) => [<>Expired {date}</>] },
  stale: { form: "attention", parts: (date) => ["Stale", <>collected {date}</>] },
  outside_period: { form: "attention", parts: (date, prefix) => [<>{lead(prefix)}{date}</>, "outside period"] },
};

function DueParts({ parts }: { parts: readonly ReactNode[] }) {
  return (
    <span className="oc-due-parts">
      {parts.map((part, index) => (
        <span key={index} className={index === 0 ? "oc-due-part-first" : "oc-due-part"}>
          {index > 0 && <span className="oc-due-sep" aria-hidden="true">{" · "}</span>}
          {part}
        </span>
      ))}
    </span>
  );
}

/**
 * A governing date with its time state: "Overdue · due 28 Nov 2026". With no
 * state the date reads plain with a clock, optionally led by a word ("Expires 14 Jan 2027").
 * `asOf` is the server's clock; with it an overdue item also says how far behind.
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
  if (state === "none") {
    return (
      <StatusMark
        form="plain"
        icon="clock"
        label={<>{lead(prefix)}<DateText value={date} /></>}
        size={size}
      />
    );
  }
  const timeForm = formOf<TimeForm, null>(TIME_FORMS, state, null);
  if (!timeForm) return <StatusMark {...UNKNOWN_STATUS} size={size} />;
  const { form, parts } = timeForm;
  const lateness = state === "overdue" && asOf ? formatLateness(date, asOf) : null;
  const items = parts(<DateText value={date} />, prefix);
  if (lateness) items.push(lateness);
  const label = items.length > 1 ? <DueParts parts={items} /> : items[0];
  return form === "plain"
    ? <StatusMark form="plain" icon="clock" label={label} size={size} />
    : <StatusMark form="attention" label={label} size={size} />;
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
  period_unavailable: { label: UNKNOWN_STATUS.label, form: "attention" },
  refused_on_submit: { label: "Refused on submit", form: "attention" },
};

export function TimeNoteText({ note }: { note: TimeNote }) {
  const { label, form, clock }: NoteForm = formOf(TIME_NOTES, note);
  return form === "plain"
    ? <StatusMark form="plain" icon={clock ? "clock" : undefined} label={label} />
    : <StatusMark form="attention" label={label} />;
}
