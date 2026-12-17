import { formatDate, formatDateTime, formatTime, isCalendarDate, parseInstant, displayTimeZone } from "../ui/format";
import { formatDate as localizedDate, formatNumber, i18n } from "./index";

/** Look up the current language when a formatter or event handler runs. */
export const translate = i18n.getFixedT(null, "policies-risks-checks");

/** Keep previously ungrouped English figures intact. */
export function formatInlineCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}

/** Match DateText in string-only labels, including UTC and calendar dates. */
export function formatInlineDate(value: string, withTime = false) {
  const instant = parseInstant(value);
  if (!instant) return i18n.t("date.unavailable");
  if (i18n.language === "en") return withTime ? formatDateTime(value) : formatDate(value);
  const date = localizedDate(instant, { day: "numeric", month: "short", year: "numeric", timeZone: displayTimeZone(value, withTime) });
  return withTime && !isCalendarDate(value) ? translate("dateTime", { date, time: formatTime(value) }) : date;
}
