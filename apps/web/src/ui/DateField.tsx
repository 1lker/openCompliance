import { DateInput, type DateInputProps } from "@astryxdesign/core/DateInput";
import { formatDate } from "./format";

/**
 * Astryx DateInput with the product's date format fixed. DateInput shows
 * "February 26, 2027" by default, so forms use this and cannot omit the format.
 */
export function DateField(props: Omit<DateInputProps, "format">) {
  return <DateInput {...props} format={formatDate} />;
}
