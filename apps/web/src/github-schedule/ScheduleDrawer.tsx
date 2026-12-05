import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";

export const MAX_INTERVAL_HOURS = 168;
/** The interval a schedule that was never set up offers: once a day. */
export const DEFAULT_INTERVAL_HOURS = 24;

export function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INTERVAL_HOURS;
}

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** A schedule's interval form, opened from a connector's schedule section. */
export default function ScheduleDrawer({
  isOpen,
  enabled,
  intervalHours,
  busy,
  error,
  subtitle = "Scheduled runs collect from the last complete checkpoint, in UTC.",
  onSave,
  onClose,
}: {
  isOpen: boolean;
  enabled: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
  /** What a scheduled run collects. */
  subtitle?: string;
  onSave: (intervalHours: number) => void;
  onClose: () => void;
}) {
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const title = enabled ? "Edit schedule" : "Enable schedule";

  useEffect(() => {
    if (isOpen) setInterval(String(intervalHours));
  }, [isOpen]);

  function submit() {
    if (valid && !busy) onSave(hours);
  }

  return (
    <FormDrawer isOpen={isOpen} title={title} subtitle={subtitle}
      onClose={onClose} onSubmit={submit} submitLabel={enabled ? "Save schedule" : "Enable schedule"} isSubmitting={busy}
      isDirty={interval !== String(intervalHours)}
      disabledReason={valid ? undefined : INTERVAL_RULE} error={error || undefined}>
      <TextInput
        label="Interval (hours)"
        type="text"
        inputMode="numeric"
        description={INTERVAL_RULE}
        value={interval}
        onChange={setInterval}
        isDisabled={busy}
        width="100%"
      />
    </FormDrawer>
  );
}
