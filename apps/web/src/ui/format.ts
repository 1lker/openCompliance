import { formatDate as localizedDate, i18n } from "../i18n";

const t = i18n.getFixedT(null, "shell-home");

/**
 * The English date format. Dates read "3 Dec 2026", times read
 * "3 Dec 2026, 09:00 UTC". Always UTC, never seconds, never ISO. The month
 * names are fixed here so every browser prints the same text.
 *
 * A time says "UTC" itself, so a label beside it never repeats the zone. A
 * value the API sends as a calendar date (OpenAPI `format: date`, written
 * `2026-12-20`) has no time to show and reads as the date alone. An instant
 * that merely falls at midnight keeps its time: its type does not say it is a
 * date.
 */
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const MS_PER_DAY = 86_400_000;
const ZONELESS_DATE_TIME = /^\d{4}-\d{2}-\d{2}T[\d:.]+$/;
const CALENDAR_DATE = /^\d{4}-\d{2}-\d{2}$/;

export function isCalendarDate(value: string): boolean {
  return CALENDAR_DATE.test(value);
}

const counts = new Map<string, Intl.NumberFormat>();

export function formatCount(value: number): string {
  let formatter = counts.get(i18n.language);
  if (!formatter) {
    formatter = new Intl.NumberFormat(i18n.language);
    counts.set(i18n.language, formatter);
  }
  return formatter.format(value);
}

/** A figure passed as a node: a number is printed as a count, anything else as it is. */
export function formatFigure<T>(value: T): T | string {
  return typeof value === "number" ? formatCount(value) : value;
}

/** Shown where a date cannot be read; never a guessed or raw value. */
export const UNAVAILABLE_DATE_TEXT = "Not available";

/**
 * Reads an ISO 8601 date or instant. A date without a time is the start of
 * that UTC day, and an instant without a zone is taken as UTC, so the result
 * never depends on the viewer's time zone.
 */
export function parseInstant(value: string): Date | null {
  const date = new Date(ZONELESS_DATE_TIME.test(value) ? `${value}Z` : value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function dayText(date: Date): string {
  if (i18n.language === "tr") return localizedDate(date, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()] ?? ""} ${date.getUTCFullYear()}`;
}

export function formatHourUtc(hour: number) {
  return formatTime(new Date(Date.UTC(2000, 0, 1, hour)).toISOString());
}

function twoDigits(value: number): string {
  return String(value).padStart(2, "0");
}

/** "3 Dec 2026" */
export function formatDate(value: string): string {
  const date = parseInstant(value);
  return date ? dayText(date) : UNAVAILABLE_DATE_TEXT;
}

/** "3 Dec 2026, 09:00 UTC"; a calendar date with no time reads "3 Dec 2026". */
export function formatDateTime(value: string): string {
  const date = parseInstant(value);
  if (!date) return UNAVAILABLE_DATE_TEXT;
  if (isCalendarDate(value)) return dayText(date);
  return `${dayText(date)}, ${twoDigits(date.getUTCHours())}:${twoDigits(date.getUTCMinutes())} UTC`;
}

/** "09:00 UTC"; a calendar date with no time reads "3 Dec 2026". */
export function formatTime(value: string): string {
  const date = parseInstant(value);
  if (!date) return UNAVAILABLE_DATE_TEXT;
  if (isCalendarDate(value)) return dayText(date);
  return `${twoDigits(date.getUTCHours())}:${twoDigits(date.getUTCMinutes())} UTC`;
}

/**
 * How many whole UTC days a governing date lies behind `asOf`: "1 day late",
 * "5 days late". Null when the date is not behind. The caller passes the
 * server's clock as `asOf`; whether the item counts as overdue is the server's
 * call, this only words the distance. Always shown beside the date itself.
 */
export function formatLateness(dueValue: string, asOfValue: string): string | null {
  const due = parseInstant(dueValue);
  const asOf = parseInstant(asOfValue);
  if (!due || !asOf) return null;
  const days = Math.floor(asOf.getTime() / MS_PER_DAY) - Math.floor(due.getTime() / MS_PER_DAY);
  if (days < 1) return null;
  return t("time.late", { count: days, value: formatCount(days) });
}

/** The last day a date holds. A stored end on it means the end was left open, never a real date to show. */
const LATEST_DATE = "9999-12-31";

/** Whether an end date stands for no end: the last day the date type holds. */
export function isOpenEnded(date: string): boolean {
  return date === LATEST_DATE;
}

/** What an open end reads as, in place of the placeholder date. */
export const NO_END_DATE = "No end date";
