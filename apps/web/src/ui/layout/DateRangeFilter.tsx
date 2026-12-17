import { Button } from "@astryxdesign/core/Button";
import { Calendar, type DateRange } from "@astryxdesign/core/Calendar";
import { Icon } from "@astryxdesign/core/Icon";
import { Popover } from "@astryxdesign/core/Popover";
import { useState } from "react";

/* PROTOTYPE (filter bar directions): one date-range chip with presets in place of two stacked date fields. */

type IsoDate = DateRange["start"];

function iso(date: Date): IsoDate {
  return date.toISOString().slice(0, 10) as IsoDate;
}

function daysBack(days: number): () => { from: string; to: string } {
  return () => {
    const end = new Date();
    const start = new Date(end);
    start.setUTCDate(start.getUTCDate() - (days - 1));
    return { from: iso(start), to: iso(end) };
  };
}

const PRESETS: readonly { label: string; range: () => { from: string; to: string } }[] = [
  { label: "Last 7 days", range: daysBack(7) },
  { label: "Last 30 days", range: daysBack(30) },
  { label: "Last 90 days", range: daysBack(90) },
  { label: "This year", range: () => ({ from: `${new Date().getUTCFullYear()}-01-01`, to: iso(new Date()) }) },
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

function day(value: string, withYear: boolean): string {
  return new Date(`${value}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: withYear ? "numeric" : undefined, timeZone: "UTC" });
}

export function dateRangeText(from?: string, to?: string): string {
  if (from && to) {
    const preset = PRESETS.find((item) => { const range = item.range(); return range.from === from && range.to === to; });
    if (preset) return preset.label;
    return `${day(from, from.slice(0, 4) !== to.slice(0, 4))} – ${day(to, true)}`;
  }
  if (from) return `From ${day(from, true)}`;
  if (to) return `Until ${day(to, true)}`;
  return "";
}

export function DateRangeFilter({ label, from, to, onChange, isLabelHidden = true }: DateRangeFilterProps) {
  const [open, setOpen] = useState(false);
  const active = Boolean(from || to);
  const text = dateRangeText(from, to);
  const value: DateRange | null = from && to ? { start: from as IsoDate, end: to as IsoDate } : null;
  return (
    <div className="oc-filter-date" data-in-form={isLabelHidden ? undefined : "true"}>
      {!isLabelHidden && <span className="oc-filter-date-label">{label}</span>}
      <div className="oc-filter-date-chip" data-active={active ? "true" : undefined}>
        <Popover
          label={label}
          isOpen={open}
          onOpenChange={setOpen}
          placement="below"
          alignment="start"
          padding={3}
          presentation="adaptive"
          content={(
            <div className="oc-filter-date-panel">
              <div className="oc-filter-date-presets" role="group" aria-label="Quick ranges">
                {PRESETS.map((preset) => {
                  const range = preset.range();
                  const chosen = range.from === from && range.to === to;
                  return (
                    <Button
                      key={preset.label}
                      label={preset.label}
                      size="sm"
                      variant={chosen ? "secondary" : "ghost"}
                      aria-pressed={chosen}
                      onClick={() => { onChange(range); setOpen(false); }}
                    />
                  );
                })}
              </div>
              <Calendar
                mode="range"
                numberOfMonths={1}
                value={value}
                onChange={(range) => onChange({ from: range.start, to: range.end })}
              />
            </div>
          )}
        >
          <button type="button" className="oc-filter-date-trigger" aria-label={active ? `${label}: ${text}` : label}>
            <Icon icon="calendar" size="sm" />
            {active && isLabelHidden ? <span className="oc-filter-date-facet">{label}</span> : null}
            <span className="oc-filter-date-value">{active ? text : (isLabelHidden ? label : "Any time")}</span>
            {!active && <Icon icon="chevronDown" size="sm" />}
          </button>
        </Popover>
        {active && (
          <button type="button" className="oc-filter-date-clear" aria-label={`Clear ${label}`} onClick={() => onChange({})}>
            <Icon icon="close" size="sm" />
          </button>
        )}
      </div>
    </div>
  );
}
