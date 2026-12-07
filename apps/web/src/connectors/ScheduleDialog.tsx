import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { FormDialog } from "../ui/overlay/Dialogs";

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** A connector schedule's interval, as its facts strip shows it. */
export function intervalText(hours: number): string {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

/** The one field of a connector's schedule: how often a scheduled run reads its source (DESIGN.md 1.6, single facts). */
export default function ScheduleDialog({ enabled, intervalHours, busy, error, onSave, onClose, subtitle }: {
  /** Whether the schedule is on now: it is edited when on, and enabled when off. */
  enabled: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
  onSave: (intervalHours: number) => void;
  onClose: () => void;
  /** What a scheduled run reads, at which interval, and until when. */
  subtitle: string;
}) {
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);

  return (
    <FormDialog
      title={enabled ? "Edit schedule" : "Enable schedule"}
      subtitle={subtitle}
      onClose={onClose}
      onSubmit={() => { if (valid && !busy) onSave(hours); }}
      submitLabel={enabled ? "Save schedule" : "Enable schedule"}
      isSubmitting={busy}
      disabledReason={!valid ? INTERVAL_RULE : undefined}
      error={error || undefined}
    >
      <TextInput
        label="Interval (hours)"
        type="text"
        inputMode="numeric"
        description={INTERVAL_RULE}
        value={interval}
        onChange={setInterval}
        isDisabled={busy}
      />
    </FormDialog>
  );
}
