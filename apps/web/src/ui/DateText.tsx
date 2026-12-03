import { formatDate, formatDateTime, parseInstant, UNAVAILABLE_DATE_TEXT } from "./format";

/**
 * A date or time in the product's one format, inside a `<time>` that keeps the
 * recorded value in `dateTime`. A value that cannot be read says so.
 */
export function DateText({ value, withTime = false }: { value: string; withTime?: boolean }) {
  if (!parseInstant(value)) return <>{UNAVAILABLE_DATE_TEXT}</>;
  return <time dateTime={value}>{withTime ? formatDateTime(value) : formatDate(value)}</time>;
}
