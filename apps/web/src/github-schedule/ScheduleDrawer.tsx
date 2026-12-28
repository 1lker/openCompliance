/** The interval every connector schedule accepts, in hours: up to one week. */
export const MAX_INTERVAL_HOURS = 168;
/** The interval a schedule that was never set up offers: once a day. */
export const DEFAULT_INTERVAL_HOURS = 24;

export function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INTERVAL_HOURS;
}
