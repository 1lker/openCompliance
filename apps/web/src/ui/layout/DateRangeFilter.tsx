import { DateRangeInput, type DateRange, type DateRangePreset } from "@astryxdesign/core/DateRangeInput";

/* PROTOTYPE (filter bar directions): one date-range chip with presets in place of two stacked date fields. */

type IsoDate = DateRange["start"];

function iso(date: Date): IsoDate {
  return date.toISOString().slice(0, 10) as IsoDate;
}

function daysBack(days: number): () => DateRange {
  return () => {
    const end = new Date();
    const start = new Date(end);
    start.setUTCDate(start.getUTCDate() - (days - 1));
    return { start: iso(start), end: iso(end) };
  };
}

const PRESETS: readonly DateRangePreset[] = [
  { label: "Last 7 days", getRange: daysBack(7) },
  { label: "Last 30 days", getRange: daysBack(30) },
  { label: "Last 90 days", getRange: daysBack(90) },
  {
    label: "This year",
    getRange: () => {
      const end = new Date();
      return { start: `${end.getUTCFullYear()}-01-01` as IsoDate, end: iso(end) };
    },
  },
];

export type DateRangeFilterProps = {
  /** The date the range narrows, as the chip names it: "Found", "Changed". */
  label: string;
  from?: string;
  to?: string;
  onChange: (range: { from?: string; to?: string }) => void;
  isLabelHidden?: boolean;
  controlClassName?: string;
  width?: string;
};

export function dateRangeValue(from?: string, to?: string): DateRange | null {
  if (!from && !to) return null;
  return { start: (from ?? "2000-01-01") as IsoDate, end: (to ?? iso(new Date())) as IsoDate };
}

export function dateRangeText(from?: string, to?: string): string {
  const format = (value: string) => new Date(`${value}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  if (from && to) return `${format(from)} to ${format(to)}`;
  if (from) return `from ${format(from)}`;
  if (to) return `until ${format(to)}`;
  return "";
}

export function DateRangeFilter({ label, from, to, onChange, isLabelHidden = true, controlClassName, width }: DateRangeFilterProps) {
  return (
    <DateRangeInput
      label={label}
      isLabelHidden={isLabelHidden}
      placeholder={isLabelHidden ? label : undefined}
      value={dateRangeValue(from, to)}
      presets={PRESETS}
      hasClear
      numberOfMonths={1}
      width={width}
      controlClassName={controlClassName}
      onChange={(range) => onChange(range ? { from: range.start, to: range.end } : {})}
    />
  );
}
