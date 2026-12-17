import { formatCount as englishCount, formatDate as englishDate, formatTime, isCalendarDate, parseInstant, displayTimeZone } from "../ui/format";
import { formatDate as localizedDate, formatNumber, i18n } from "./index";

// Resolve non-component labels at the point of use so language changes also reach formatters.
export const translate = i18n.getFixedT(null, "incidents-actions-registers");

// Plain strings in selectors and field hints follow DateText's UTC presentation.
export function formatDate(value: string, withTime = false) {
  const date = parseInstant(value);
  if (!date) return i18n.t("date.unavailable");
  return i18n.language === "en" ? englishDate(value, withTime)
    : localizedDate(date, { day: "numeric", month: "short", year: "numeric", timeZone: displayTimeZone(value, withTime) });
}

export function formatDateTime(value: string) {
  const date = formatDate(value, true);
  return isCalendarDate(value) || !parseInstant(value) ? date
    : translate("timeWithDate", { date, time: formatTime(value) });
}

export function formatCount(value: number) {
  return i18n.language === "en" ? englishCount(value) : formatNumber(value);
}

export const overflowLabels = {
  get more() { return translate("moreFilters"); },
  trigger(activeCount: number) {
    return activeCount ? translate("activeFilters", { total: formatCount(activeCount) }) : translate("filters");
  },
};
