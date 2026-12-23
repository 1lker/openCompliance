import { useTranslation } from "react-i18next";
import { connectorCount } from "../connectors/connectorText";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useMissingInput } from "../ui/forms/useMissingInput";

export const MAX_INTERVAL_HOURS = 168;
/** The interval a schedule that was never set up offers: once a day. */
export const DEFAULT_INTERVAL_HOURS = 24;

export function isInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_INTERVAL_HOURS;
}

/** A schedule's interval form, opened from a connector's schedule section. */
export default function ScheduleDrawer({
  isOpen,
  enabled,
  intervalHours,
  busy,
  error,
  subtitle,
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
  const { t } = useTranslation("evidence-connectors");
  const intervalRule = t("connectors.enterAWholeNumberFrom1To", { limit: connectorCount(MAX_INTERVAL_HOURS) });
  const [interval, setInterval] = useState(String(intervalHours));
  const hours = Number(interval.trim());
  const valid = /^[0-9]+$/.test(interval.trim()) && isInterval(hours);
  const title = enabled ? t("connectors.editSchedule") : t("connectors.enableSchedule");

  useEffect(() => {
    if (isOpen) setInterval(String(intervalHours));
  }, [isOpen]);

  function submit() {
    if (valid && !busy) onSave(hours);
  }

  const { showMissing, missingStatus } = useMissingInput(valid ? null : ["interval", intervalRule], isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={title}
      onClose={onClose} onSubmit={submit} submitLabel={enabled ? t("connectors.saveSchedule") : t("connectors.enableSchedule")} isSubmitting={busy}
      isDirty={interval !== String(intervalHours)}
      onMissing={showMissing} error={error || undefined}>
      <FormSection title={t("providers.common.schedule")} description={subtitle ?? t("connectors.githubSchedule.scheduleHint")}>
      <TextInput
        label={t("connectors.intervalHours")} status={missingStatus("interval")}
        type="text"
        inputMode="numeric"
        labelTooltip={intervalRule}
        value={interval}
        onChange={setInterval}
        isDisabled={busy}
      />
      </FormSection>
    </FormDrawer>
  );
}
