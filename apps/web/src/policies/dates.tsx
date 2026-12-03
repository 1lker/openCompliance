import type { ISODateString } from "@astryxdesign/core/Calendar";

const dateFormatter = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export function formatPolicyDate(value: string) {
  return dateFormatter.format(new Date(`${value}T00:00:00Z`));
}

export function dateInputFormat(value: ISODateString) {
  return formatPolicyDate(value);
}

export function PolicyDate({ value, missing }: { value: string | null; missing: string }) {
  return value === null ? missing : <time dateTime={value}>{formatPolicyDate(value)}</time>;
}
