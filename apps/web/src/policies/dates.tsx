import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";

export function dateInputFormat(value: ISODateString) {
  return formatDate(value);
}

export function PolicyDate({ value, missing }: { value: string | null; missing: string }) {
  return value === null ? missing : <DateText value={value} />;
}
