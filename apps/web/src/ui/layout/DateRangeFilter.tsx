import { Button } from "@astryxdesign/core/Button";
import { Calendar, type DateRange } from "@astryxdesign/core/Calendar";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { Popover } from "@astryxdesign/core/Popover";
import { useRef, useState } from "react";
import { translate } from "../../i18n/controlsFrameworks";
import { formatCount, formatDate } from "../format";
import "./page.css";

type IsoDate = DateRange["start"];

const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

function isoDay(date: Date): string {
  return date.toISOString().slice(0, 10);
}

/** A range that ends on the current UTC day and holds `days` days, both ends counted. */
function lastDays(days: number): DateRangeValue {
  const end = new Date();
  const start = new Date(end);
  start.setUTCDate(start.getUTCDate() - (days - 1));
  return { from: isoDay(start), to: isoDay(end) };
}

/** The quick ranges, in UTC days as the server compares them; each is read when it is used, never kept past midnight. */
const PRESETS: readonly { key: "dateRangeLast7" | "dateRangeLast30" | "dateRangeLast90" | "dateRangeThisYear"; range: () => DateRangeValue }[] = [
  { key: "dateRangeLast7", range: () => lastDays(7) },
  { key: "dateRangeLast30", range: () => lastDays(30) },
  { key: "dateRangeLast90", range: () => lastDays(90) },
  { key: "dateRangeThisYear", range: () => ({ from: `${new Date().getUTCFullYear()}-01-01`, to: isoDay(new Date()) }) },
];

/** One more for a report's period (`isRequired`), which looks back further than a list of recent records. */
const YEAR_PRESET = { key: "dateRangeLast365", range: () => lastDays(365) } as const;
const REPORT_PRESETS = [...PRESETS, YEAR_PRESET];

export type DateRangeValue = { from?: string; to?: string };

export type DateRangeFilterProps = {
  /** The date the range narrows, as the chip names it: "Found", "Period". */
  label: string;
  /** First day of the range, `YYYY-MM-DD`. */
  from?: string;
  /** Last day of the range, `YYYY-MM-DD`. */
  to?: string;
  /** Called with both days, or with neither when the range is cleared. */
  onChange: (range: DateRangeValue) => void;
  /** False inside the "Filters" popover, where the field names itself above its button as the selectors do. */
  isLabelHidden?: boolean;
  /**
   * The range is the period a report covers, which always has one: the button says it ("Last 90 days"), it cannot be
   * cleared, and no day after today can be chosen.
   */
  isRequired?: boolean;
  /** The most days the range may hold. */
  maxDays?: number;
};

function validDay(value: string | undefined): string | undefined {
  return value !== undefined && ISO_DAY.test(value) ? value : undefined;
}

/**
 * What a chosen range reads as: the quick range it equals today ("Last 30 days"), else its two days
 * ("18 Nov 2026 – 17 Dec 2026"), else the one day an address set ("From 18 Nov 2026"). Empty with no range.
 */
export function dateRangeText(from: string | undefined, to: string | undefined): string {
  const first = validDay(from);
  const last = validDay(to);
  if (first && last) {
    const preset = REPORT_PRESETS.find((item) => {
      const range = item.range();
      return range.from === first && range.to === last;
    });
    if (preset) return translate(preset.key);
    return translate("dateRangeBetween", { from: formatDate(first), to: formatDate(last) });
  }
  if (first) return translate("dateRangeFrom", { date: formatDate(first) });
  if (last) return translate("dateRangeUntil", { date: formatDate(last) });
  return "";
}

/**
 * One date-range filter for a register's toolbar (tables spec, "Filters"): a button in the row's one control shape,
 * `Found ⌄` until a range is chosen, then tinted with the selection count with a clear button, as a facet chip reads. It
 * opens the quick ranges above a one-month calendar: under the button at a fine pointer, as a sheet on a phone. It
 * stands where two date fields (a first and a last day) stood, which took two controls for one fact.
 *
 * Days are UTC days, as the register's API compares them; the panel's name says so. An address that sets one day only
 * still reads ("From 18 Nov 2026") and can be cleared; the calendar itself always sets both days.
 */
export function DateRangeFilter({ label, from, to, onChange, isLabelHidden = true, isRequired = false, maxDays }: DateRangeFilterProps) {
  const [open, setOpen] = useState(false);
  const first = validDay(from);
  const last = validDay(to);
  const presets = isRequired ? REPORT_PRESETS : PRESETS;
  const active = Boolean(first || last);
  /** A report's period is a choice, not a filter that is on: no tint, no count, no clear button. */
  const isFilter = active && !isRequired;
  const text = dateRangeText(first, last);
  const value: DateRange | null = first && last ? { start: first as IsoDate, end: last as IsoDate } : null;
  const fieldLabel = translate("dateRangeUtc", { facet: label });
  // Early in January "Last 7 days" and "This year" can be the same days: the first that matches is the pressed one.
  const chosenKey = presets.find((item) => {
    const range = item.range();
    return range.from === first && range.to === last;
  })?.key;
  const chipRef = useRef<HTMLDivElement>(null);
  // The clear button leaves with the range: focus goes to the chip's own button, or, when the cleared chip folds into
  // "Filters", to that button, so a keyboard user is not sent back to the top of the page.
  const clear = () => {
    const chip = chipRef.current;
    const bar = chip?.closest<HTMLElement>(".oc-filter-bar") ?? null;
    onChange({});
    requestAnimationFrame(() => {
      const trigger = chip?.isConnected ? chip.querySelector<HTMLElement>(".oc-filter-date-trigger") : null;
      (trigger ?? bar?.querySelector<HTMLElement>(".oc-filter-overflow-trigger"))?.focus();
    });
  };
  const choose = (range: DateRangeValue) => {
    onChange(range);
    setOpen(false);
  };
  return (
    <div className="oc-filter-date" data-in-form={isLabelHidden ? undefined : "true"}>
      {!isLabelHidden && <span className="oc-filter-date-label" aria-hidden="true">{fieldLabel}</span>}
      <div ref={chipRef} className="oc-filter-date-chip" data-active={isFilter ? "true" : undefined}>
        <Popover
          label={fieldLabel}
          isOpen={open}
          onOpenChange={setOpen}
          placement="below"
          alignment="start"
          padding={3}
          presentation="adaptive"
          content={(
            <div className="oc-filter-date-panel">
              <Text type="supporting" color="secondary">{fieldLabel}</Text>
              <div className="oc-filter-date-presets" role="group" aria-label={translate("dateRangeQuick")}>
                {presets.map((preset) => {
                  const range = preset.range();
                  const chosen = preset.key === chosenKey;
                  return (
                    <Button
                      key={preset.key}
                      label={translate(preset.key)}
                      size="sm"
                      variant={chosen ? "secondary" : "ghost"}
                      aria-pressed={chosen}
                      onClick={() => choose(range)}
                    />
                  );
                })}
              </div>
              <Calendar
                mode="range"
                numberOfMonths={1}
                value={value}
                max={isRequired ? isoDay(new Date()) as IsoDate : undefined}
                maxRangeSpan={maxDays}
                onChange={(range) => choose({ from: range.start, to: range.end })}
              />
            </div>
          )}
        >
          <Button
            label={active || !isLabelHidden
              ? translate("namedFilter", { facet: fieldLabel, value: active ? text : translate("dateRangeAny") })
              : fieldLabel}
            variant="ghost"
            className="oc-filter-date-trigger"
            icon={<Icon icon="calendar" size="sm" />}
            endContent={isFilter ? undefined : <Icon icon="chevronDown" size="sm" />}
          >
            {isFilter && isLabelHidden ? <span className="oc-filter-date-facet">{label}</span> : null}
            <span className="oc-filter-date-value">{isFilter && isLabelHidden
              ? translate("selectionTotal", { value: formatCount(1) })
              : active ? text : (isLabelHidden ? label : translate("dateRangeAny"))}</span>
          </Button>
        </Popover>
        {isFilter && (
          <Button
            label={translate("dateRangeClear", { facet: label })}
            variant="ghost"
            className="oc-filter-date-clear"
            icon={<Icon icon="close" size="sm" />}
            isIconOnly
            onClick={clear}
          />
        )}
      </div>
    </div>
  );
}
