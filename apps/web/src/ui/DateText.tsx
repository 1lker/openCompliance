import { formatDate, formatDateTime, parseInstant, UNAVAILABLE_DATE_TEXT } from "./format";
import "./ui.css";

/**
 * A date or time in the product's one format, inside a `<time>` that keeps the
 * recorded value in `dateTime`. A value that cannot be read says so. A date (and
 * each part of a date with its time) stays whole across lines wherever it is
 * rendered (`ui.css`); a date with its time may still break between the day and
 * the time so a narrow container wraps it without cutting either.
 */
export function DateText({ value, withTime = false }: { value: string; withTime?: boolean }) {
  if (!parseInstant(value)) return <>{UNAVAILABLE_DATE_TEXT}</>;
  const text = withTime ? formatDateTime(value) : formatDate(value);
  const day = withTime ? text.indexOf(", ") : -1;
  return (
    <time dateTime={value} className={day === -1 ? "oc-date-part" : undefined}>
      {day === -1
        ? text
        : <><span className="oc-date-part">{text.slice(0, day + 1)}</span> <span className="oc-date-part">{text.slice(day + 2)}</span></>}
    </time>
  );
}
