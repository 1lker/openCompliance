import { Trans, useTranslation } from "react-i18next";
import { translate } from "../../i18n/controlsFrameworks";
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


type PlainTimeState = "due_soon" | "waiting" | "expiring" | "period_ended" | "in_period";

const lead = (prefix: string | undefined) => (prefix ? `${prefix} ` : "");

const PLAIN_TIME_PARTS: Record<PlainTimeState, (date: ReactNode, prefix: string | undefined) => ReactNode[]> = {
  due_soon: (date) => [<>{translate("due")} {date}</>],
  waiting: (date) => [<>{translate("waitingSince")} {date}</>],
  expiring: (date) => [<>{translate("expires")} {date}</>],
  period_ended: (date) => [<>{translate("periodEnded")} {date}</>],
  in_period: (date, prefix) => [<>{lead(prefix)}{date}</>, translate("inPeriod")],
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
  noDateText,
  assignmentDate,
  hasDateHeaders,
  isExact = false,
  size = "body",
}: {
  date: string | null;
  state: TimeState;
  prefix?: string;
  asOf?: string;
  noDateText?: string;
  /** Assignment rows have a separate status slot and show the assignment day on wide screens. */
  assignmentDate?: string;
  hasDateHeaders?: boolean;
  /** A deadline that may hold a time of day (an exception's expiry): shown with its time and zone when it has one. */
  isExact?: boolean;
  size?: StatusTextSize;
}) {
  const { t } = useTranslation("controls-frameworks");
  if (assignmentDate) {
    const late = date && asOf ? formatLateness(date, asOf) : null;
    return (
      <span className="oc-assignment-dates">
        <span>{hasDateHeaders ? <DateText value={assignmentDate} /> : <Trans ns="policies-risks-checks" i18nKey="ack.assignedDate" components={{ date: <DateText value={assignmentDate} /> }} />}</span>
        <span>
          {late && <span className="oc-late-days">{late} · </span>}
          {date && hasDateHeaders ? <DateText value={date} /> : date ? <Trans ns="policies-risks-checks" i18nKey="ack.dueOn" components={{ date: <DateText value={date} /> }} /> : t("noDueDate")}
        </span>
      </span>
    );
  }
  if (!date) return <Text type={size} color="secondary">{noDateText ?? t("noDueDate")}</Text>;
  const dateNode = <DateText value={date} withTime={isExact ? "whenSet" : false} />;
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
        label={<time dateTime={date}>{t("dueToday")}</time>}
        size={size}
      />
    );
  }
  if (state === "overdue") {
    const lateness = asOf ? formatLateness(date, asOf) : null;
    return (
      <StatusMark
        form="attention"
        label={t("overdueText")}
        detail={[<>{t("dueText")} {dateNode}</>, lateness]}
        size={size}
      />
    );
  }
  if (state === "stale") {
    return (
      <StatusMark
        form="attention"
        label={t("stale")}
        detail={<>{t("collected")} {dateNode}</>}
        size={size}
      />
    );
  }
  if (state === "expired") {
    return (
      <StatusMark
        form="attention"
        label={t("expired")}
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
          <StatusMark form="attention" label={t("outsidePeriod")} size={size} />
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
  period_not_started: { get label() { return translate("periodNotStarted"); }, form: "plain", clock: true },
  checking_period: { get label() { return translate("checkingPeriod"); }, form: "plain" },
  period_check_failed: { get label() { return translate("periodCheckFailed"); }, form: "attention" },
  period_unavailable: { get label() { return UNKNOWN_STATUS.label; }, form: "plain" },
  refused_on_submit: { get label() { return translate("refusedOnSubmit"); }, form: "attention" },
};

export function TimeNoteText({ note }: { note: TimeNote }) {
  const { label, form, clock }: NoteForm = formOf(TIME_NOTES, note);
  return form === "plain"
    ? <StatusMark form="plain" icon={clock ? "clock" : undefined} label={label} />
    : <StatusMark form="attention" label={label} />;
}
