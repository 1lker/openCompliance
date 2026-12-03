const calendarDateFormatter = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** Shows a UTC calendar date such as 2026-12-03 as "3 Dec 2026" and keeps the ISO value in `dateTime`. */
export default function CalendarDate({ value }: { value: string }) {
  return (
    <time dateTime={value} className="check-timestamp">
      {calendarDateFormatter.format(new Date(`${value}T00:00:00Z`))}
    </time>
  );
}
