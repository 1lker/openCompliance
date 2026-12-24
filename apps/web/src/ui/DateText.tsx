import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { formatCount, formatDate, formatDateTime, formatTime, hasTimeOfDay, isCalendarDate, parseInstant, utcTooltip, viewerDay } from "./format";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import "./ui.css";

/**
 * Where a time is not a target of its own: inside a link, a button or another control (the time may be its whole
 * label), inside a table row (a register can hold hundreds of rows, each would gain a tab stop), and inside a list
 * row that opens something. There the UTC form stays the hover `title`. A list row that opens nothing (Home's recent
 * activity, a record's history) has no such conflict: its time takes focus like any other.
 */
const INSIDE_A_TARGET = [
  "a[href]", "button", "summary", "label",
  "[role='button']", "[role='link']", "[role='option']", "[role='menuitem']", "[role='tab']",
  "tr", "[role='row']", ".oc-list-row-item[data-interactive]",
].join(", ");

/**
 * The `<time>` of a value shown in the viewer's zone. Where that differs from UTC, the UTC form is its tooltip, and a
 * time that stands on its own takes keyboard focus so the tooltip opens on focus and on a tap as it does on hover: the
 * exact UTC time is what an auditor quotes. A value that reads the same in UTC (a calendar day, a viewer in UTC) is
 * plain text. The tooltip is attached to the element itself, so the `<time>` stays valid inside a paragraph.
 */
function TimeElement({ value, inUtc, className, children, focusInRow = false }: {
  value: string;
  inUtc: string | undefined;
  className?: string;
  focusInRow?: boolean;
  children: ReactNode;
}) {
  const ref = useRef<HTMLTimeElement>(null);
  const [standsAlone, setStandsAlone] = useState(false);
  const hasTooltip = inUtc !== undefined;
  useLayoutEffect(() => {
    if (!hasTooltip) return;
    setStandsAlone(ref.current?.parentElement?.closest(INSIDE_A_TARGET) == null);
  }, [hasTooltip]);
  if (!hasTooltip || (!standsAlone && !focusInRow)) {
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
  relative = false,
  hasRelativeHint = false,
  showsRecordedValue = false,
}: {
  value: string;
  /** `"whenSet"`: the time is shown when the value was recorded with one (a deadline entered to the minute), and a value that names a day stays a day. */
  withTime?: boolean | "whenSet";
  timeOnly?: boolean;
  relative?: boolean;
  hasRelativeHint?: boolean;
  /**
   * The tooltip is the value as recorded (`2026-12-17T11:52:47.301976Z`), for every viewer: the activity log, where
   * the recorded instant is quoted to the fraction of a second.
   */
  showsRecordedValue?: boolean;
}) {
  const { t } = useTranslation();
  const { t: timeText } = useTranslation("shell-home");
  const instant = parseInstant(value);
  if (!instant) return <>{t("date.unavailable")}</>;
  if (relative) return <RelativeTime value={value} isCompact showsRecordedValue={showsRecordedValue} />;
  const showsTime = withTime === "whenSet" ? hasTimeOfDay(value) : withTime;
  const clock = (timeOnly || showsTime) && !isCalendarDate(value) ? formatTime(value) : undefined;
  const date = formatDate(value, clock !== undefined);
  const inUtc = showsRecordedValue ? value : utcTooltip(value, clock !== undefined) ?? undefined;
  if (!clock || timeOnly) {
    return <TimeElement value={value} inUtc={inUtc} className="oc-date-part">{clock ?? date}</TimeElement>;
  }
  return (
    <TimeElement value={value} inUtc={hasRelativeHint ? [relativePhrase(instant, Date.now(), timeText), inUtc].filter(Boolean).join(" · ") : inUtc}>
      <span className="oc-date-part">{date},</span>{" "}<span className="oc-date-part">{clock}</span>
    </TimeElement>
  );
}

function relativePhrase(at: Date, now: number, t: TFunction<"shell-home">) {
  const minutes = Math.max(0, Math.round((now - at.getTime()) / 60000));
  return minutes < 1 ? t("shell.justNow") : minutes < 60 ? t("time.min", { value: formatCount(minutes) }) : minutes < 60 * 24 ? t("time.h", { value: formatCount(Math.round(minutes / 60)) }) : t("time.d", { value: formatCount(Math.round(minutes / 1440)) });
}

/**
 * A recent event's date and time followed by how long ago it was: `15 Dec 2026, 21:03 UTC (4 h ago)`, the time in the viewer's zone. The relative
 * phrase never stands alone (DESIGN.md, dates). For a list that is read by recency; a governing date stays a `DueText`.
 * Each of the three parts stays whole, and the text may break between them, so a narrow box or large text wraps it
 * without cutting a part (`ui.css`).
 */
export function RelativeTime({ value, now = Date.now(), isCompact = false, showsRecordedValue = false }: {
  value: string;
  now?: number;
  /**
   * Only the relative phrase ("2 min ago") on screen, for a card that states how fresh its figure is; a screen reader
   * also hears the date and time, which stay on the element as its machine-readable value.
   */
  isCompact?: boolean;
  showsRecordedValue?: boolean;
}) {
  const { t } = useTranslation("shell-home");
  const at = parseInstant(value);
  if (!at) return <>{t("setup.notAvailable")}</>;
  const ago = relativePhrase(at, now, t);
  const text = formatDateTime(value);
  const inUtc = utcTooltip(value) ?? undefined;
  if (isCompact) {
    return (
      <TimeElement value={value} inUtc={showsRecordedValue ? value : inUtc} focusInRow={showsRecordedValue} className="oc-relative-time">
        {ago}<VisuallyHidden>{`, ${text}`}</VisuallyHidden>
      </TimeElement>
    );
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

/**
 * How many days ago something was, for a row read by recency (a check's latest run on Home): `Today`, `2 d ago`, then
 * the date from seven days on. An instant counts in the viewer's days and a calendar day against the UTC day of
 * `asOf`, the server's clock, so the phrase agrees with the date behind it. The date is the element's title and what a
 * screen reader hears.
 */
export function DaysAgo({ value, asOf }: { value: string; asOf: string }) {
  const { t } = useTranslation("shell-home");
  const day = parseInstant(value);
  const today = parseInstant(asOf);
  if (!day) return <>{t("setup.notAvailable")}</>;
  const date = formatDate(value);
  const dayNumber = (moment: string) => Math.floor(Date.parse(hasTimeOfDay(value) ? viewerDay(moment) : moment) / 86_400_000);
  const days = today ? dayNumber(asOf) - dayNumber(value) : null;
  if (days === null || days < 0 || days >= 7) return <time dateTime={value} className="oc-date-part">{date}</time>;
  return (
    <time dateTime={value} title={date} className="oc-relative-time">
      {days === 0 ? t("home.today") : t("time.d", { value: formatCount(days) })}
      <VisuallyHidden>{`, ${date}`}</VisuallyHidden>
    </time>
  );
}
