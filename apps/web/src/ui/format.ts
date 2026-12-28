import { formatDate as localizedDate, formatNumber, i18n } from "../i18n";
import { translate as commonText } from "../i18n/common";

const t = i18n.getFixedT(null, "shell-home");

/**
 * The English date format. Dates read "3 Dec 2026", times read
 * "3 Dec 2026, 12:00 GMT+3": the viewer's own time zone, named after the
 * time ("UTC" for a viewer in UTC), never seconds, never ISO. The month names
 * are fixed here so every browser prints the same text.
 *
 * A time names its zone itself, so a label beside it never repeats the zone,
 * and a screenshot of it stays exact. `DateText` and `RelativeTime` keep the
 * UTC form in the tooltip. A value the API sends as a calendar date (OpenAPI
 * `format: date`, written `2026-12-20`) has no time and no zone: it reads as
 * that date for every viewer. An instant that merely falls at midnight keeps
 * its time: its type does not say it is a date.
 */
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const MS_PER_DAY = 86_400_000;
const ZONELESS_DATE_TIME = /^\d{4}-\d{2}-\d{2}T[\d:.]+$/;
const CALENDAR_DATE = /^\d{4}-\d{2}-\d{2}$/;

export function isCalendarDate(value: string): boolean {
  return CALENDAR_DATE.test(value);
}

/** Counts use the same grouping as the member’s number preview. */
export function formatCount(value: number): string {
  return formatNumber(value);
}

/** How much a count changed, with its sign: "+12", "−4", "0". */
export function formatNumberChange(change: number): string {
  return formatNumber(change, { signDisplay: "exceptZero" });
}

/** A figure passed as a node: a number is printed as a count, anything else as it is. */
export function formatFigure<T>(value: T): T | string {
  return typeof value === "number" ? formatCount(value) : value;
}

/** Shown where a date cannot be read; never a guessed or raw value. */
export const unavailableDateText = (): string => commonText("status.unknown");

/**
 * Reads an ISO 8601 date or instant. A date without a time is the start of
 * that UTC day, and an instant without a zone is taken as UTC, so the result
 * never depends on the viewer's time zone.
 */
export function parseInstant(value: string): Date | null {
  const date = new Date(ZONELESS_DATE_TIME.test(value) ? `${value}Z` : value);
  return Number.isNaN(date.getTime()) ? null : date;
}

const UTC = "UTC";

/** The viewer's time zone as the browser reports it; UTC where it reports none. */
export function viewerTimeZone(): string {
  try {
    return new Intl.DateTimeFormat().resolvedOptions().timeZone || UTC;
  } catch {
    return UTC;
  }
}

const UTC_MIDNIGHT = /T00:00(:00(\.0+)?)?(Z|[+-]00:?00)?$/;

/**
 * Whether a value names a day, not a moment: a calendar date, or an instant at exactly midnight UTC shown without its
 * time. The second is how a date someone picked is stored where the column holds an instant (a token's expiry "at the
 * start of 20 Dec (UTC)", an exception's last day): its day is the UTC day for every viewer, never the day before.
 */
function namesUtcDay(value: string, withTime: boolean): boolean {
  return isCalendarDate(value) || (!withTime && UTC_MIDNIGHT.test(value));
}

/** Whether a value was recorded with a time of day: not a calendar date and not midnight UTC, which stands for a day. */
export function hasTimeOfDay(value: string): boolean {
  return !namesUtcDay(value, false);
}

/**
 * The zone a value is read in: a value that names a day is read as written (UTC), any other instant in the viewer's
 * zone. `withTime` says the time is shown beside the day, so the day must be the one that time falls on. Pass the
 * result as `timeZone` wherever a date is formatted outside this file.
 */
export function displayTimeZone(value: string, withTime = false): string {
  return namesUtcDay(value, withTime) ? UTC : viewerTimeZone();
}

type ClockParts = { year: number; month: number; day: number; hour: number; minute: number; zone: string };

const partFormats = new Map<string, Intl.DateTimeFormat>();

/** The calendar and clock fields of an instant in a zone, with the zone's short name (`UTC`, `GMT+3`, `GMT-3:30`). */
function clockParts(date: Date, timeZone: string): ClockParts {
  if (timeZone === UTC) {
    return {
      year: date.getUTCFullYear(), month: date.getUTCMonth(), day: date.getUTCDate(),
      hour: date.getUTCHours(), minute: date.getUTCMinutes(), zone: UTC,
    };
  }
  let format = partFormats.get(timeZone);
  if (!format) {
    format = new Intl.DateTimeFormat("en-GB", {
      timeZone, year: "numeric", month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit",
      hourCycle: "h23", timeZoneName: "shortOffset",
    });
    partFormats.set(timeZone, format);
  }
  const found: Record<string, string> = {};
  for (const part of format.formatToParts(date)) found[part.type] = part.value;
  const zone = found.timeZoneName ?? UTC;
  return {
    year: Number(found.year), month: Number(found.month) - 1, day: Number(found.day),
    hour: Number(found.hour), minute: Number(found.minute),
    // A zone that stands on UTC today (London in winter, Reykjavik) reads "GMT"; UTC is the word the app uses.
    zone: zone === "GMT" ? UTC : zone,
  };
}

/**
 * The viewer's calendar day of a moment, written `2026-12-12`: the key that groups events by day beside times shown
 * in the viewer's zone. `formatDate` reads the key back as that same day.
 */
export function viewerDay(value: string | number): string {
  const date = typeof value === "number" ? new Date(value) : parseInstant(value);
  if (!date || Number.isNaN(date.getTime())) return "";
  const parts = clockParts(date, viewerTimeZone());
  return `${String(parts.year).padStart(4, "0")}-${twoDigits(parts.month + 1)}-${twoDigits(parts.day)}`;
}

function dayText(date: Date, timeZone: string): string {
  if (i18n.language !== "en") {
    return localizedDate(date, { day: "numeric", month: "short", year: "numeric", timeZone });
  }
  const parts = clockParts(date, timeZone);
  return `${parts.day} ${MONTHS[parts.month] ?? ""} ${parts.year}`;
}

/** A calendar date without its year, "22 Dec": a chart's axis, whose period is written in full beside it. */
export function formatDayMonth(day: string): string {
  const date = parseInstant(day);
  if (!date) return unavailableDateText();
  if (i18n.language !== "en") return localizedDate(date, { day: "numeric", month: "short", timeZone: UTC });
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()] ?? ""}`;
}

/** The days from one calendar date to another, both counted: "16 – 22 Dec 2026", "28 Nov – 4 Dec 2026", "22 Dec 2026". */
export function formatDaySpan(from: string, to: string): string {
  const start = parseInstant(from);
  const end = parseInstant(to);
  if (!start || !end) return unavailableDateText();
  if (from === to) return formatDate(to);
  if (i18n.language !== "en") {
    return new Intl.DateTimeFormat(i18n.language, { day: "numeric", month: "short", year: "numeric", timeZone: UTC })
      .formatRange(start, end);
  }
  if (start.getUTCFullYear() !== end.getUTCFullYear()) return `${formatDate(from)} – ${formatDate(to)}`;
  const first = start.getUTCMonth() === end.getUTCMonth() ? String(start.getUTCDate()) : formatDayMonth(from);
  return `${first} – ${formatDate(to)}`;
}

function clockText(date: Date, timeZone: string): string {
  const parts = clockParts(date, timeZone);
  return `${twoDigits(parts.hour)}:${twoDigits(parts.minute)} ${parts.zone}`;
}

/** The hour of a daily schedule the server keeps in UTC, in the viewer's zone: `09:00 GMT+3`. */
export function formatHourUtc(hour: number) {
  return formatTime(new Date(Date.UTC(new Date().getUTCFullYear(), new Date().getUTCMonth(), new Date().getUTCDate(), hour)).toISOString());
}

function twoDigits(value: number): string {
  return String(value).padStart(2, "0");
}

/**
 * "3 Dec 2026". A moment reads as the viewer's day; a value that names a day (a calendar date, or midnight UTC shown
 * without its time) as that UTC day. Pass `withTime` when the time is printed beside it.
 */
export function formatDate(value: string, withTime = false): string {
  const date = parseInstant(value);
  return date ? dayText(date, displayTimeZone(value, withTime)) : unavailableDateText();
}

/** "3 Dec 2026, 12:00 GMT+3" in the viewer's zone; a calendar date with no time reads "3 Dec 2026". */
export function formatDateTime(value: string): string {
  const date = parseInstant(value);
  if (!date) return unavailableDateText();
  if (isCalendarDate(value)) return dayText(date, UTC);
  const timeZone = viewerTimeZone();
  return `${dayText(date, timeZone)}, ${clockText(date, timeZone)}`;
}

/** "12:00 GMT+3" in the viewer's zone; a calendar date with no time reads "3 Dec 2026". */
export function formatTime(value: string): string {
  const date = parseInstant(value);
  if (!date) return unavailableDateText();
  if (isCalendarDate(value)) return dayText(date, UTC);
  return clockText(date, viewerTimeZone());
}

/**
 * The same instant in UTC, "3 Dec 2026, 09:00 UTC", for the tooltip of a time shown in another zone. Null for a
 * value that names a day, an unreadable value, and a viewer whose zone already reads UTC at that instant.
 */
export function utcTooltip(value: string, withTime = true): string | null {
  const date = parseInstant(value);
  if (!date || namesUtcDay(value, withTime)) return null;
  if (clockParts(date, viewerTimeZone()).zone === UTC) return null;
  return `${dayText(date, UTC)}, ${clockText(date, UTC)}`;
}

/** How many whole UTC days a governing date lies behind `asOf`; 0 when it is not behind or either date can't be read. */
export function daysLate(dueValue: string, asOfValue: string): number {
  const due = parseInstant(dueValue);
  const asOf = parseInstant(asOfValue);
  if (!due || !asOf) return 0;
  return Math.max(0, Math.floor(asOf.getTime() / MS_PER_DAY) - Math.floor(due.getTime() / MS_PER_DAY));
}

/**
 * How many whole UTC days a governing date lies behind `asOf`: "1 day late",
 * "5 days late". Null when the date is not behind. The caller passes the
 * server's clock as `asOf`; whether the item counts as overdue is the server's
 * call, this only words the distance. Always shown beside the date itself.
 */
export function formatLateness(dueValue: string, asOfValue: string): string | null {
  const days = daysLate(dueValue, asOfValue);
  if (days < 1) return null;
  return t("time.late", { count: days, value: formatCount(days) });
}

/** The last day a date holds. A stored end on it means the end was left open, never a real date to show. */
const LATEST_DATE = "9999-12-31";

/** Whether an end date stands for no end: the last day the date type holds. */
export function isOpenEnded(date: string): boolean {
  return date === LATEST_DATE;
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
/** A length reads in hours up to two days, then in whole days. */
const HOURS_UNTIL = 2 * DAY;

/** An amount of time in words, `24 hours`. */
export function formatPeriod(amount: number, unit: "minute" | "hour" | "day" | "month"): string {
  return new Intl.NumberFormat(i18n.language, { style: "unit", unit, unitDisplay: "long" }).format(amount);
}

/** The time between two instants in the largest unit that says something, `5 days`; nothing when they are not in order. */
export function formatDuration(from: string, to: string): string | undefined {
  const length = Date.parse(to) - Date.parse(from);
  if (!(length >= 0)) return undefined;
  const [unit, size] = length < HOUR ? ["minute", MINUTE] as const : length < HOURS_UNTIL ? ["hour", HOUR] as const : ["day", DAY] as const;
  return formatPeriod(Math.floor(length / size), unit);
}

/** A share from 0 to 1 as a percentage with at most one decimal, in the reader's language. */
export function formatPercent(share: number): string {
  return new Intl.NumberFormat(i18n.language, { style: "percent", maximumFractionDigits: 1 }).format(share);
}
