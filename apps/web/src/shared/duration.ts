import { formatCount, translate } from "../i18n/incidents-actions-registers";

export const MINUTES_PER_HOUR = 60;
export const MINUTES_PER_DAY = 1440;

/** Whole minutes in every unit they fill, so two different durations never read the same: `45 min`, `4 h`, `1 d 30 min`. */
export function formatMinutes(minutes: number): string {
  const days = Math.floor(minutes / MINUTES_PER_DAY);
  const hours = Math.floor((minutes % MINUTES_PER_DAY) / MINUTES_PER_HOUR);
  const rest = minutes % MINUTES_PER_HOUR;
  const parts: string[] = [];
  if (days > 0) parts.push(translate("durationDays", { total: formatCount(days) }));
  if (hours > 0) parts.push(translate("durationHours", { total: formatCount(hours) }));
  if (rest > 0) parts.push(translate("durationMinutes", { total: formatCount(rest) }));
  return parts.length > 0 ? parts.join(" ") : translate("durationMinutes", { total: formatCount(0) });
}
