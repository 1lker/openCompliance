import { formatDate, formatDateTime, formatTime, isCalendarDate, parseInstant, displayTimeZone } from "../ui/format";
import { formatDate as localizedDate, formatNumber, i18n } from "./index";

/** Look up the current language when formatters and event handlers run. */
export const translate = i18n.getFixedT(null, "security-operations");

/** Keep the original ungrouped English counts in inline text. */
export function formatInlineCount(value: number) {
  return formatNumber(value, { useGrouping: i18n.language !== "en" });
}

/** Match DateText where a selector or tooltip accepts only plain text. */
export function dateLabel(value: string, withTime = false): string {
  const date = parseInstant(value);
  if (!date) return i18n.t("date.unavailable");
  if (i18n.language === "en") return withTime ? formatDateTime(value) : formatDate(value);
  const day = localizedDate(date, { day: "numeric", month: "short", year: "numeric", timeZone: displayTimeZone(value, withTime) });
  return withTime && !isCalendarDate(value)
    ? translate("common.dateTime", { day, time: formatTime(value) })
    : day;
}
