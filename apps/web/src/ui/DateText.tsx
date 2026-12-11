import { formatDate, formatDateTime, formatTime, parseInstant, UNAVAILABLE_DATE_TEXT } from "./format";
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
