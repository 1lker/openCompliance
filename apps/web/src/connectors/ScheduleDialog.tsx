import { useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectorText";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { isInterval, MAX_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { FormDialog } from "../ui/overlay/Dialogs";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** A connector schedule's interval, as its facts strip shows it. */
export function intervalText(hours: number): string {
  return connectorText("connectors.interval", { count: hours, hours: connectorCount(hours) });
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
  subtitle?: string;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);

  const { showMissing, missingStatus } = useMissingInput(valid ? null : ["interval", t("connectors.enterAWholeNumberFrom1To", { limit: connectorCount(MAX_INTERVAL_HOURS) })]);
  return (
    <FormDialog
      title={enabled ? t("connectors.editSchedule") : t("connectors.enableSchedule")}
      subtitle={subtitle}
      onClose={onClose}
      onSubmit={() => { if (valid && !busy) onSave(hours); }}
      submitLabel={enabled ? t("connectors.saveSchedule") : t("connectors.enableSchedule")}
      isSubmitting={busy}
      onMissing={showMissing}
      error={error || undefined}
    >
      <TextInput
        label={t("connectors.intervalHours")} status={missingStatus("interval")}
        type="text"
        inputMode="numeric"
        labelTooltip={t("connectors.enterAWholeNumberFrom1To", { limit: connectorCount(MAX_INTERVAL_HOURS) })}
        value={interval}
        onChange={setInterval}
        isDisabled={busy}
      />
    </FormDialog>
  );
}
