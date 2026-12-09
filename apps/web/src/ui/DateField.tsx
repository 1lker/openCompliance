import { DateInput, type DateInputProps } from "@astryxdesign/core/DateInput";
import { isControlDate } from "../controls/transport";
import { formatDate } from "./format";

/** Converts a validated calendar ISO date string (`YYYY-MM-DD`) into an Astryx `DateField` value. */
export function toDateValue(value: string): DateInputProps["value"] {
  return isControlDate(value) ? (value as DateInputProps["value"]) : undefined;
}

/**
 * Astryx DateInput with the product's date format fixed. DateInput shows
 * "February 26, 2027" by default, so forms use this and cannot omit the format.
 */
export function DateField(props: Omit<DateInputProps, "format">) {
  return <DateInput {...props} format={formatDate} />;
}
