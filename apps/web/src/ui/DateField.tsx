import { DateInput, type DateInputProps } from "@astryxdesign/core/DateInput";
import { useRef } from "react";
import { isControlDate } from "../controls/transport";
import { formatDate } from "./format";

/** Converts a validated calendar ISO date string (`YYYY-MM-DD`) into an Astryx `DateField` value. */
export function toDateValue(value: string): DateInputProps["value"] {
  return isControlDate(value) ? (value as DateInputProps["value"]) : undefined;
}

export type DateFieldProps = Omit<DateInputProps, "format" | "presentation" | "nativePicker"> & {
  /**
   * @deprecated Ignored: every date field uses one responsive presentation, with no per-screen override.
   * Accepted only so existing call sites keep compiling until they drop it.
   */
  presentation?: DateInputProps["presentation"];
  /** @deprecated Ignored, as `presentation` is. */
  nativePicker?: DateInputProps["nativePicker"];
};

/**
 * Astryx DateInput with the product's date format and one responsive presentation for every screen: a typed field
 * with a calendar on a fine pointer, the device's picker on a coarse one. A per-screen `presentation` or
 * `nativePicker` is ignored. DateInput shows "February 26, 2027" by default, so forms use this and cannot omit the
 * format.
 *
 * DateInput keeps text it rejects on screen and leaves the caller's last date in place. A caller that passes
 * `onEntryErrorChange` handles that itself. For every other caller, once Enter or leaving the field keeps rejected
 * text, the caller's date is cleared, so the form never submits a date other than the one shown.
 */
export function DateField({
  presentation: _presentation,
  nativePicker: _nativePicker,
  value,
  onChange,
  onEntryErrorChange,
  onBlur,
  onKeyDown,
  ...props
}: DateFieldProps) {
  void _presentation;
  void _nativePicker;
  const rejected = useRef(false);
  // Runs after DateInput's own blur or Enter handling, which reports whether the text it keeps is rejected.
  function clearRejectedDate() {
    if (rejected.current && value !== undefined) onChange?.(undefined);
  }
  return (
    <DateInput
      {...props}
      value={value}
      onChange={onChange}
      onEntryErrorChange={onEntryErrorChange ?? ((entryError) => { rejected.current = entryError !== null; })}
      onBlur={(event) => {
        clearRejectedDate();
        onBlur?.(event);
      }}
      onKeyDown={(event) => {
        if (event.key === "Enter") clearRejectedDate();
        onKeyDown?.(event);
      }}
      format={formatDate}
    />
  );
}
