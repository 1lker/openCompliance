import { useTranslation } from "react-i18next";
import { formatCount, formatDate, formatDateTime, formatTime, isCalendarDate, parseInstant, utcTooltip } from "./format";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import "./ui.css";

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
}: {
  value: string;
  withTime?: boolean;
  timeOnly?: boolean;
}) {
  const { t } = useTranslation();
  const instant = parseInstant(value);
  if (!instant) return <>{t("date.unavailable")}</>;
  const clock = (timeOnly || withTime) && !isCalendarDate(value) ? formatTime(value) : undefined;
  const date = formatDate(value, clock !== undefined);
  const inUtc = utcTooltip(value, clock !== undefined) ?? undefined;
  if (!clock || timeOnly) {
    return <time dateTime={value} title={inUtc} className="oc-date-part">{clock ?? date}</time>;
  }
  return (
    <time dateTime={value} title={inUtc}>
      <span className="oc-date-part">{date},</span>{" "}<span className="oc-date-part">{clock}</span>
    </time>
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
    return <time dateTime={value} title={inUtc} className="oc-relative-time">{ago}<VisuallyHidden>{`, ${text}`}</VisuallyHidden></time>;
  }
  const day = text.indexOf(", ");
  return (
    <time dateTime={value} title={inUtc} className="oc-relative-time">
      {day === -1
        ? <span className="oc-date-part">{text}</span>
        : <><span className="oc-date-part">{text.slice(0, day + 1)}</span> <span className="oc-date-part">{text.slice(day + 2)}</span></>}
      {" "}
      <span className="oc-date-part">{`(${ago})`}</span>
    </time>
  );
}
