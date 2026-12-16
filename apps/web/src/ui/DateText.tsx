import { formatDate, formatDateTime, formatTime, parseInstant, UNAVAILABLE_DATE_TEXT } from "./format";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import "./ui.css";

/**
 * A date or time in the product's one format, inside a `<time>` that keeps the
 * recorded value in `dateTime`. A value that cannot be read says so. A date or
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
  if (!parseInstant(value)) return <>{UNAVAILABLE_DATE_TEXT}</>;
  const text = timeOnly ? formatTime(value) : withTime ? formatDateTime(value) : formatDate(value);
  const day = withTime && !timeOnly ? text.indexOf(", ") : -1;
  return (
    <time dateTime={value} className={day === -1 ? "oc-date-part" : undefined}>
      {day === -1
        ? text
        : <><span className="oc-date-part">{text.slice(0, day + 1)}</span> <span className="oc-date-part">{text.slice(day + 2)}</span></>}
    </time>
  );
}

/**
 * When a recent event happened, as Linear, GitHub and Vercel say it: `just now`, `12 min ago`, `4 h ago`, `3 d ago`,
 * and from seven days on the date alone (`3 Dec 2026`), because an age in weeks is arithmetic the reader has to undo.
 * The exact time (`15 Dec 2026, 21:03 UTC`) is the element's tooltip, and `dateTime` keeps the recorded value. For a
 * list read by recency (Inbox, Home's latest check); a date that governs work stays a `DueText`, and a log or a
 * record's facts keep the full `DateText`.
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
  const at = parseInstant(value);
  if (!at) return <>{UNAVAILABLE_DATE_TEXT}</>;
  const minutes = Math.max(0, Math.round((now - at.getTime()) / 60000));
  const text = minutes < 1
    ? "just now"
    : minutes < 60
      ? `${minutes} min ago`
      : minutes < 60 * 24
        ? `${Math.round(minutes / 60)} h ago`
        : minutes < 60 * 24 * 7
          ? `${Math.round(minutes / 1440)} d ago`
          : formatDate(value);
  if (isCompact) {
    return <time dateTime={value} className="oc-relative-time">{text}<VisuallyHidden>{`, ${formatDateTime(value)}`}</VisuallyHidden></time>;
  }
  return (
    <time dateTime={value} title={formatDateTime(value)} className="oc-date-part">{text}</time>
  );
}
