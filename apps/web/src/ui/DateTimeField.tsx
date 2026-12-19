import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { translate as commonText } from "../i18n/common";
import { DateField } from "./DateField";
import { parseInstant } from "./format";
import { FormRow, TightStack } from "./layout";

export type UtcDateTimeDraft = {
  date: string;
  time: string;
};

export type ParsedUtcDateTime =
  | { kind: "empty" }
  | { kind: "valid"; iso: string }
  | { kind: "invalid"; part: "date" | "time"; message: string };

const UTC_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const UTC_TIME_PATTERN = /^([01]\d|2[0-3]):([0-5]\d)$/;
const MS_PER_HOUR = 3_600_000;

function twoDigits(value: number): string {
  return String(value).padStart(2, "0");
}

export function emptyDateTimeDraft(): UtcDateTimeDraft {
  return { date: "", time: "" };
}

export function nowUtcDraft(): UtcDateTimeDraft {
  const now = new Date();
  return {
    date: `${now.getUTCFullYear()}-${twoDigits(now.getUTCMonth() + 1)}-${twoDigits(now.getUTCDate())}`,
    time: `${twoDigits(now.getUTCHours())}:${twoDigits(now.getUTCMinutes())}`,
  };
}

export function isoToDraft(iso: string | null | undefined): UtcDateTimeDraft {
  if (!iso) return emptyDateTimeDraft();
  const parsed = parseInstant(iso);
  if (!parsed) return emptyDateTimeDraft();
  return {
    date: `${parsed.getUTCFullYear()}-${twoDigits(parsed.getUTCMonth() + 1)}-${twoDigits(parsed.getUTCDate())}`,
    time: `${twoDigits(parsed.getUTCHours())}:${twoDigits(parsed.getUTCMinutes())}`,
  };
}

export function isValidUtcDate(value: string): boolean {
  const match = UTC_DATE_PATTERN.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

export function isValidUtcTime(value: string): boolean {
  return UTC_TIME_PATTERN.test(value);
}

export function parseUtcDateTime(
  draft: UtcDateTimeDraft,
  label: string,
  required: boolean,
): ParsedUtcDateTime {
  const date = draft.date.trim();
  const time = draft.time.trim();
  const names = { label, lowerLabel: label.toLocaleLowerCase(i18n.language) };
  if (!date && !time) {
    return required
      ? { kind: "invalid", part: "date", message: commonText("dateTime.enterDate", names) }
      : { kind: "empty" };
  }
  if (!isValidUtcDate(date)) {
    return { kind: "invalid", part: "date", message: commonText("dateTime.invalidDate", names) };
  }
  if (!isValidUtcTime(time)) {
    return {
      kind: "invalid",
      part: "time",
      message: commonText("dateTime.invalidTime", names),
    };
  }
  return { kind: "valid", iso: `${date}T${time}:00Z` };
}

export function sameDateTimeDraft(left: UtcDateTimeDraft, right: UtcDateTimeDraft): boolean {
  return left.date.trim() === right.date.trim() && left.time.trim() === right.time.trim();
}

/** Preview-only UTC arithmetic (e.g. statutory 72-hour deadline); server remains authoritative once saved. */
export function addHoursUtc(iso: string, hours: number): string | null {
  const parsed = parseInstant(iso);
  if (!parsed) return null;
  return new Date(parsed.getTime() + hours * MS_PER_HOUR).toISOString().replace(".000Z", "Z");
}

export function compareIsoInstants(left: string, right: string): number {
  const leftTime = parseInstant(left)?.getTime() ?? 0;
  const rightTime = parseInstant(right)?.getTime() ?? 0;
  return leftTime - rightTime;
}

/**
 * The one date and time field every form uses (DESIGN.md 5.1): the shared `DateField`, so the date reads in the
 * product's format, beside a 24-hour UTC time. Astryx `DateTimeInput` shows its date in the locale's long US form and
 * takes no format, so forms use this in place of it and of a native `datetime-local` input.
 */
export function DateTimeField({
  label,
  dateLabel,
  timeLabel,
  description,
  value,
  onChange,
  onBlur,
  isOptional = false,
  isDisabled = false,
  min,
  max,
  error,
}: {
  label: string;
  dateLabel?: string;
  timeLabel?: string;
  description?: string;
  value: UtcDateTimeDraft;
  onChange: (next: UtcDateTimeDraft) => void;
  onBlur?: () => void;
  isOptional?: boolean;
  isDisabled?: boolean;
  /** The first day the date picker offers; a typed day before it is rejected, as an unreadable one is. */
  min?: DateInputProps["min"];
  /** The last day the date picker offers; a typed day after it is rejected, as an unreadable one is. */
  max?: DateInputProps["max"];
  error?: { part: "date" | "time"; message: string } | null;
}) {
  const { t } = useTranslation("common");
  const resolvedDateLabel = dateLabel ?? t("dateTime.dateLabel", { label });
  const resolvedTimeLabel = timeLabel ?? t("dateTime.timeLabel", { label });
  const dateStatus = error?.part === "date" ? { type: "error" as const, message: error.message } : undefined;
  const timeStatus = error?.part === "time" ? { type: "error" as const, message: error.message } : undefined;

  return (
    <TightStack>
      <FormRow>
        <DateField
          label={resolvedDateLabel}
          value={isValidUtcDate(value.date.trim()) ? (value.date.trim() as DateInputProps["value"]) : undefined}
          onChange={(nextDate) => onChange({ ...value, date: nextDate ?? "" })}
          isOptional={isOptional}
          isDisabled={isDisabled}
          min={min}
          max={max}
          status={dateStatus}
        />
        <TextInput
          label={resolvedTimeLabel}
          placeholder={t("dateTime.timePlaceholder")}
          value={value.time}
          onChange={(nextTime) => onChange({ ...value, time: nextTime })}
          onBlur={onBlur}
          isOptional={isOptional}
          isDisabled={isDisabled}
          status={timeStatus}
        />
      </FormRow>
      {description && <Text type="supporting" color="secondary">{description}</Text>}
    </TightStack>
  );
}
