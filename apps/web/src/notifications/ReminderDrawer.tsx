import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { formatHourUtc } from "../ui/format";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import type { ReminderInput, WorkspaceReminderSettings } from "./transport";

const weekdayKeys = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] as const;

export function weekdayLabel(day: number) {
  return i18n.t(`shell-home:notifications.${weekdayKeys[day - 1]}`);
}

const DUE_SOON_MAX = 32767;

/** The workspace's reminder schedule (DESIGN.md 1.6, form drawer): when digests are prepared and what counts as due soon. */
export function ReminderDrawer({ settings, busy, error, onClose, onSave }: {
  settings: WorkspaceReminderSettings;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSave: (input: ReminderInput) => void;
}) {
  const { t } = useTranslation("shell-home");
  const hourOptions = Array.from({ length: 24 }, (_, value) => ({ value: String(value), label: formatHourUtc(value) }));
  const dayOptions = weekdayKeys.map((_, index) => ({ value: String(index + 1), label: weekdayLabel(index + 1) }));
  const [hour, setHour] = useState(String(settings.digestHourUtc));
  const [day, setDay] = useState(String(settings.weeklyDigestDay));
  const [dueSoon, setDueSoon] = useState(settings.dueSoonDays == null ? "" : String(settings.dueSoonDays));
  const [submitted, setSubmitted] = useState(false);

  const entered = dueSoon.trim();
  const days = Number(entered);
  const dueSoonProblem = entered === "" || (/^[0-9]+$/.test(entered) && days >= 1 && days <= DUE_SOON_MAX) ? undefined : t("notifications.daysRule", { max: DUE_SOON_MAX });
  const isDirty = hour !== String(settings.digestHourUtc) || day !== String(settings.weeklyDigestDay)
    || entered !== (settings.dueSoonDays == null ? "" : String(settings.dueSoonDays));

  return (
    <FormDrawer
      title={t("notifications.editReminders")}
      onClose={onClose}
      onSubmit={() => {
        setSubmitted(true);
        if (busy || dueSoonProblem) return;
        onSave({ digestHourUtc: Number(hour), weeklyDigestDay: Number(day), dueSoonDays: entered === "" ? null : days });
      }}
      submitLabel={t("notifications.saveReminders")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <Selector
        label={t("notifications.dailyDigest")}
        labelTooltip={t("notifications.dailyHelp")}
        options={hourOptions}
        value={hour}
        isDisabled={busy}
        onChange={(value) => { if (typeof value === "string") setHour(value); }}
      />
      <Selector
        label={t("notifications.weeklyDay")}
        labelTooltip={t("notifications.weeklyHelp")}
        options={dayOptions}
        value={day}
        isDisabled={busy}
        onChange={(value) => { if (typeof value === "string") setDay(value); }}
      />
      <TextInput
        label={t("notifications.dueDays")}
        type="text"
        inputMode="numeric"
        isOptional
        labelTooltip={t("notifications.dueHelp")}
        value={dueSoon}
        isDisabled={busy}
        status={submitted && dueSoonProblem ? { type: "error", message: dueSoonProblem } : undefined}
        onChange={setDueSoon}
      />
    </FormDrawer>
  );
}
