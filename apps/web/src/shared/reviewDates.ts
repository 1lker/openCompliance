/** A year from today, as a UTC day: when a new system is reviewed first unless the member picks another day. */
export function aYearFromToday(): string {
  const day = new Date();
  day.setUTCFullYear(day.getUTCFullYear() + 1);
  return day.toISOString().slice(0, 10);
}
