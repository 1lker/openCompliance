import { DateInput, type DateInputProps } from "@astryxdesign/core/DateInput";
import { useCallback, useEffect, useRef, useState } from "react";
import { isControlDate } from "../controls/transport";
import { formatDate } from "./format";

/** Converts a validated calendar ISO date string (`YYYY-MM-DD`) into an Astryx `DateField` value. */
export function toDateValue(value: string): DateInputProps["value"] {
  return isControlDate(value) ? (value as DateInputProps["value"]) : undefined;
}

const SAYS_UTC = /\bUTC\b/;

/**
 * A date the server compares with the current UTC day says so once (DESIGN.md, Dates): in its label, unless the label
 * or its help already names the zone. A field that opts out with `utcSuffix={false}` keeps its label as given.
 */
function utcDateLabel(label: string, help: string | undefined, utcSuffix: boolean): string {
  if (!utcSuffix || SAYS_UTC.test(label) || (help !== undefined && SAYS_UTC.test(help))) return label;
  return `${label} (UTC)`;
}

export type DateFieldProps = Omit<DateInputProps, "format" | "presentation" | "nativePicker" | "ref"> & {
  /**
   * @deprecated Ignored: every date field uses one responsive presentation, with no per-screen override.
   * Accepted only so existing call sites keep compiling until they drop it.
   */
  presentation?: DateInputProps["presentation"];
  /** @deprecated Ignored, as `presentation` is. */
  nativePicker?: DateInputProps["nativePicker"];
  /**
   * Adds `(UTC)` after the label unless it is false. Pass false for a date the server never compares with a UTC day:
   * a plain recorded date, one checked against the person's own today, or one checked against the latest day begun
   * anywhere (UTC+14, as evidence dates are). Keep it for a due, review or expiry date and
   * for a date that may not be in the future.
   */
  utcSuffix?: boolean;
};

/**
 * Astryx DateInput with the product's date format, a label that says the day is UTC (`utcDateLabel`, unless `utcSuffix`
 * is false), and one responsive presentation for every screen: a typed field with a calendar on a fine pointer, the
 * device's picker on a coarse one. A per-screen `presentation` or `nativePicker` is ignored. DateInput shows
 * "February 26, 2027" by default, so forms use this and cannot omit the format.
 *
 * DateInput keeps text it rejects on screen and leaves the caller's last date in place, so a form would submit a day
 * other than the one shown. A caller that passes `onEntryErrorChange` handles that itself. For every other caller, a
 * form holds its submit while the field shows rejected text: the date is neither sent as it was nor cleared, the field
 * keeps its error and takes focus. The caller's date is never changed. While the text is rejected the field says why,
 * in place of a `status` the caller passes, which shows again once the text is cleared or a day is entered.
 */
export function DateField({
  presentation: _presentation,
  nativePicker: _nativePicker,
  onEntryErrorChange,
  status,
  label,
  utcSuffix = true,
  ...props
}: DateFieldProps) {
  void _presentation;
  void _nativePicker;
  const input = useRef<HTMLInputElement | null>(null);
  // The ref is read by the submit hold in the same event that reports the rejection; the state replaces `status`.
  const rejected = useRef(false);
  const [showsRejection, setShowsRejection] = useState(false);
  const handlesRejection = onEntryErrorChange !== undefined;
  const trackRejection = useCallback((entryError: unknown) => {
    rejected.current = entryError !== null;
    setShowsRejection(entryError !== null);
  }, []);

  useEffect(() => {
    if (handlesRejection) return;
    // Stops the submit before the form's own handler runs, so every form is covered without code of its own.
    const hold = (event: Event) => {
      const field = input.current;
      if (!rejected.current || !field || !(event.target instanceof HTMLFormElement) || !event.target.contains(field)) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      field.focus();
    };
    document.addEventListener("submit", hold, true);
    return () => document.removeEventListener("submit", hold, true);
  }, [handlesRejection]);

  return (
    <DateInput
      {...props}
      label={utcDateLabel(label, typeof props.description === "string" ? props.description : undefined, utcSuffix)}
      ref={input}
      status={showsRejection ? undefined : status}
      onEntryErrorChange={onEntryErrorChange ?? trackRejection}
      format={formatDate}
    />
  );
}
