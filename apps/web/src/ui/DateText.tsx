import { formatDate, formatDateTime, formatTime, parseInstant, UNAVAILABLE_DATE_TEXT } from "./format";

/**
 * A date or time in the product's one format, inside a `<time>` that keeps the
 * recorded value in `dateTime`. A value that cannot be read says so. A date with its
 * time marks the one place it may break, between the day and the time, so a narrow
 * status can wrap it without cutting either (`ui.css`).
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
    <time dateTime={value}>
      {day === -1
        ? text
        : <><span className="oc-date-part">{text.slice(0, day + 1)}</span> <span className="oc-date-part">{text.slice(day + 2)}</span></>}
    </time>
  );
}
