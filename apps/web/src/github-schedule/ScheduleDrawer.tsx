import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";

export const MAX_INTERVAL_HOURS = 168;

export function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INTERVAL_HOURS;
}

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** The schedule's interval form, opened from the GitHub schedule section's action. */
export default function ScheduleDrawer({
  isOpen,
  enabled,
  intervalHours,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen: boolean;
  enabled: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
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
    <FormDrawer isOpen={isOpen} title={title} subtitle="Scheduled runs collect from the last complete checkpoint, in UTC."
      onClose={onClose} onSubmit={submit} submitLabel={enabled ? "Save schedule" : "Enable schedule"} isSubmitting={busy}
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
