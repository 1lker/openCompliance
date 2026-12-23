/** A year from today, as a UTC day: when a new system is reviewed first unless the member picks another day. */
export function aYearFromToday(): string {
  const day = new Date();
  day.setUTCFullYear(day.getUTCFullYear() + 1);
  return day.toISOString().slice(0, 10);
}

/** Today's UTC date as YYYY-MM-DD, the day the server counts due dates by. */
export function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}
