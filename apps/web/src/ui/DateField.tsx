import { DateInput, type DateInputProps } from "@astryxdesign/core/DateInput";
import { isControlDate } from "../controls/transport";
import { formatDate } from "./format";

/** Converts a validated calendar ISO date string (`YYYY-MM-DD`) into an Astryx `DateField` value. */
export function toDateValue(value: string): DateInputProps["value"] {
  return isControlDate(value) ? (value as DateInputProps["value"]) : undefined;
}

export type DateFieldProps = Omit<DateInputProps, "format" | "presentation" | "nativePicker"> & {
  /**
   * @deprecated Decision 15(d): `DateField` always uses Astryx's single responsive default
   * (`adaptive-native`). Accepted only so untouched call sites keep compiling until removed.
   */
  presentation?: DateInputProps["presentation"];
  /**
   * @deprecated Decision 15(d): `DateField` always uses Astryx's single responsive default
   * (`adaptive-native`).
   */
  nativePicker?: DateInputProps["nativePicker"];
};

/**
 * Astryx DateInput with the product's date format and responsive presentation fixed.
 * DateInput shows "February 26, 2027" by default, so forms use this and cannot omit the format.
 * Decision 15(d): every DateField uses Astryx's single responsive default (`adaptive-native`:
 * typed field + calendar popover on fine pointers, native picker on coarse pointers), ignoring
 * per-screen `presentation` and `nativePicker` overrides.
 */
export function DateField({
  presentation: _presentation,
  nativePicker: _nativePicker,
  ...props
}: DateFieldProps) {
  void _presentation;
  void _nativePicker;
  return <DateInput {...props} format={formatDate} />;
}
