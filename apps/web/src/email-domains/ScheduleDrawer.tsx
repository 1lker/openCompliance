import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { FormDrawer } from "../ui/overlay/FormDrawer";

const INTERVAL_RULE = `Enter a whole number from 1 to ${MAX_INTERVAL_HOURS}.`;

/** The hours between scheduled runs of every listed domain. */
export default function ScheduleDrawer({ isOpen, intervalHours, busy, error, onSave, onClose }: {
  isOpen: boolean;
  intervalHours: number;
  busy: boolean;
  error: string;
  onSave: (intervalHours: number) => void;
  onClose: () => void;
}) {
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);

  useEffect(() => {
    if (isOpen) setInterval(String(intervalHours));
  }, [isOpen]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <FormDrawer isOpen={isOpen} title="Edit schedule" subtitle="Every listed domain is read again after this many hours."
      onClose={onClose} onSubmit={() => { if (valid && !busy) onSave(hours); }} submitLabel="Save schedule"
      isSubmitting={busy} disabledReason={valid ? undefined : INTERVAL_RULE} error={error || undefined}>
      <TextInput label="Interval (hours)" type="text" inputMode="numeric" description={INTERVAL_RULE}
        value={interval} onChange={setInterval} isDisabled={busy} width="100%" />
    </FormDrawer>
  );
}
