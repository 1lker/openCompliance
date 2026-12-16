import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import type { ReminderInput, WorkspaceReminderSettings } from "./transport";

export const weekdayLabels = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"] as const;

export function hourLabel(value: number) {
  return `${String(value).padStart(2, "0")}:00 UTC`;
}

const hourOptions = Array.from({ length: 24 }, (_, hour) => ({ value: String(hour), label: hourLabel(hour) }));
const dayOptions = weekdayLabels.map((label, index) => ({ value: String(index + 1), label }));
const DUE_SOON_MAX = 32767;
const DUE_SOON_RULE = `Enter a whole number of days from 1 to ${DUE_SOON_MAX}, or leave it empty.`;

/** The workspace's reminder schedule (DESIGN.md 1.6, form drawer): when digests are prepared and what counts as due soon. */
export function ReminderDrawer({ settings, busy, error, onClose, onSave }: {
  settings: WorkspaceReminderSettings;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSave: (input: ReminderInput) => void;
}) {
  const [hour, setHour] = useState(String(settings.digestHourUtc));
  const [day, setDay] = useState(String(settings.weeklyDigestDay));
  const [dueSoon, setDueSoon] = useState(settings.dueSoonDays == null ? "" : String(settings.dueSoonDays));
  const [submitted, setSubmitted] = useState(false);

  const entered = dueSoon.trim();
  const days = Number(entered);
  const dueSoonProblem = entered === "" || (/^[0-9]+$/.test(entered) && days >= 1 && days <= DUE_SOON_MAX) ? undefined : DUE_SOON_RULE;
  const isDirty = hour !== String(settings.digestHourUtc) || day !== String(settings.weeklyDigestDay)
    || entered !== (settings.dueSoonDays == null ? "" : String(settings.dueSoonDays));

  return (
    <FormDrawer
      title="Edit reminders"
      onClose={onClose}
      onSubmit={() => {
        setSubmitted(true);
        if (busy || dueSoonProblem) return;
        onSave({ digestHourUtc: Number(hour), weeklyDigestDay: Number(day), dueSoonDays: entered === "" ? null : days });
      }}
      submitLabel="Save reminders"
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <Selector
        label="Daily digest"
        description="The hour from which each member's digest is prepared."
        options={hourOptions}
        value={hour}
        isDisabled={busy}
        onChange={(value) => { if (typeof value === "string") setHour(value); }}
      />
      <Selector
        label="Weekly digest day"
        description="The day members who chose a weekly digest get it."
        options={dayOptions}
        value={day}
        isDisabled={busy}
        onChange={(value) => { if (typeof value === "string") setDay(value); }}
      />
      <TextInput
        label="Due soon (days)"
        type="text"
        inputMode="numeric"
        isOptional
        description="Work due within this many days is listed in digests. Empty lists overdue work only."
        value={dueSoon}
        isDisabled={busy}
        status={submitted && dueSoonProblem ? { type: "error", message: dueSoonProblem } : undefined}
        onChange={setDueSoon}
      />
    </FormDrawer>
  );
}
