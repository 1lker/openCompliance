/** Today in UTC (YYYY-MM-DD), the day the server compares dates with. */
export function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}
