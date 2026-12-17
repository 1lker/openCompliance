import { useTranslation } from "react-i18next";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { formatCount, formatDate, formatDateTime, formatTime, hasTimeOfDay, isCalendarDate, parseInstant, utcTooltip } from "./format";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import "./ui.css";

/**
 * Where a time is not a target of its own: inside a link, a button or another control (the time may be its whole
 * label), and inside a row that opens something (a register row with a link, trigger or button; a list row that is
 * clickable), which would gain a tab stop per row and take the row's tap. There the UTC form stays the hover `title`.
 * A row that opens nothing (Home's recent activity, a record's history, Inbox) has no such conflict: its time takes
 * focus like any other.
 */
const INSIDE_A_TARGET = [
  "a[href]", "button", "summary", "label",
  "[role='button']", "[role='link']", "[role='option']", "[role='menuitem']", "[role='tab']",
  ":is(tr, [role='row']):has(a[href], .oc-row-trigger, button)", ".oc-list-row-item[data-interactive]",
].join(", ");

/**
 * The `<time>` of a value shown in the viewer's zone. Where that differs from UTC, the UTC form is its tooltip, and a
 * time that stands on its own takes keyboard focus so the tooltip opens on focus and on a tap as it does on hover: the
 * exact UTC time is what an auditor quotes. A value that reads the same in UTC (a calendar day, a viewer in UTC) is
 * plain text. The tooltip is attached to the element itself, so the `<time>` stays valid inside a paragraph.
 */
function TimeElement({ value, inUtc, className, children }: {
  value: string;
  inUtc: string | undefined;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLTimeElement>(null);
  const [standsAlone, setStandsAlone] = useState(false);
  const hasTooltip = inUtc !== undefined;
  useLayoutEffect(() => {
    if (!hasTooltip) return;
    setStandsAlone(ref.current?.parentElement?.closest(INSIDE_A_TARGET) == null);
  }, [hasTooltip]);
  if (!hasTooltip || !standsAlone) {
    return <time ref={ref} dateTime={value} title={inUtc} className={className}>{children}</time>;
  }
  return (
    <>
      <time ref={ref} dateTime={value} className={className ? `${className} oc-time-utc` : "oc-time-utc"} tabIndex={0}>
        {children}
      </time>
      <Tooltip anchorRef={ref} content={inUtc} touchTrigger="tap" />
    </>
  );
}

/**
 * A date or time in the active language and the viewer's time zone, inside a `<time>` that keeps the
 * recorded value in `dateTime`. A time names its zone (`12:00 GMT+3`) and, for a viewer outside UTC, carries the UTC
 * form as its tooltip; a calendar date reads the same for everyone. A value that cannot be read says so. A date or
 * time (and each part of a date with its time) stays whole across lines wherever
 * it is rendered (`ui.css`); a date with its time may still break between the
 * day and the time so a narrow container wraps it without cutting either.
 */
export function DateText({
  value,
  withTime = false,
  timeOnly = false,
  showsRecordedValue = false,
}: {
  value: string;
  /** `"whenSet"`: the time is shown when the value was recorded with one (a deadline entered to the minute), and a value that names a day stays a day. */
  withTime?: boolean | "whenSet";
  timeOnly?: boolean;
  /**
   * The tooltip is the value as recorded (`2026-12-17T11:52:47.301976Z`), for every viewer: the activity log, where
   * the recorded instant is quoted to the fraction of a second.
   */
  showsRecordedValue?: boolean;
}) {
  const { t } = useTranslation();
  const instant = parseInstant(value);
  if (!instant) return <>{t("date.unavailable")}</>;
  const showsTime = withTime === "whenSet" ? hasTimeOfDay(value) : withTime;
  const clock = (timeOnly || showsTime) && !isCalendarDate(value) ? formatTime(value) : undefined;
  const date = formatDate(value, clock !== undefined);
  const inUtc = showsRecordedValue ? value : utcTooltip(value, clock !== undefined) ?? undefined;
  if (!clock || timeOnly) {
    return <TimeElement value={value} inUtc={inUtc} className="oc-date-part">{clock ?? date}</TimeElement>;
  }
  return (
    <TimeElement value={value} inUtc={inUtc}>
      <span className="oc-date-part">{date},</span>{" "}<span className="oc-date-part">{clock}</span>
    </TimeElement>
  );
}

/**
 * A recent event's date and time followed by how long ago it was: `15 Dec 2026, 21:03 UTC (4 h ago)`, the time in the viewer's zone. The relative
 * phrase never stands alone (DESIGN.md, dates). For a list that is read by recency; a governing date stays a `DueText`.
 * Each of the three parts stays whole, and the text may break between them, so a narrow box or large text wraps it
 * without cutting a part (`ui.css`).
 */
export function RelativeTime({ value, now = Date.now(), isCompact = false }: {
  value: string;
  now?: number;
  /**
   * Only the relative phrase ("2 min ago") on screen, for a card that states how fresh its figure is; a screen reader
   * also hears the date and time, which stay on the element as its machine-readable value.
   */
  isCompact?: boolean;
}) {
  const { t } = useTranslation("shell-home");
  const at = parseInstant(value);
  if (!at) return <>{t("setup.notAvailable")}</>;
  const minutes = Math.max(0, Math.round((now - at.getTime()) / 60000));
  const ago = minutes < 1 ? t("shell.justNow") : minutes < 60 ? t("time.min", { value: formatCount(minutes) }) : minutes < 60 * 24 ? t("time.h", { value: formatCount(Math.round(minutes / 60)) }) : t("time.d", { value: formatCount(Math.round(minutes / 1440)) });
  const text = formatDateTime(value);
  const inUtc = utcTooltip(value) ?? undefined;
  if (isCompact) {
    return <TimeElement value={value} inUtc={inUtc} className="oc-relative-time">{ago}<VisuallyHidden>{`, ${text}`}</VisuallyHidden></TimeElement>;
  }
  const day = text.indexOf(", ");
  return (
    <TimeElement value={value} inUtc={inUtc} className="oc-relative-time">
      {day === -1
        ? <span className="oc-date-part">{text}</span>
        : <><span className="oc-date-part">{text.slice(0, day + 1)}</span> <span className="oc-date-part">{text.slice(day + 2)}</span></>}
      {" "}
      <span className="oc-date-part">{`(${ago})`}</span>
    </TimeElement>
  );
}
