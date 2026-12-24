import { useTranslation } from "react-i18next";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type ReactNode } from "react";
import { isControlDate } from "../controls/transport";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** Current UTC calendar date (`YYYY-MM-DD`). */
export function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

export type TimedExcludeDrawerProps = {
  isOpen?: boolean;
  /** True when updating an existing exclusion; changes the title and submit button label. */
  editing: boolean;
  initialReason?: string;
  initialExpiresOn?: string;
  size?: "default" | "wide";
  subtitle?: string;
  busy: boolean;
  error?: string;
  /** Account identity and role context shown above the form fields. */
  subject?: ReactNode;
  onSave: (reason: string, expiresOn: string) => void;
  onClose: () => void;
};

/**
 * Shared form drawer for timed administrator exclusions (Okta and Microsoft Entra ID):
 * records a required reason and an inclusive UTC expiry date (`>= today`).
 */
export function TimedExcludeDrawer({
  isOpen = true,
  editing,
  initialReason = "",
  initialExpiresOn = "",
  size = "default",
  subtitle,
  busy,
  error,
  subject,
  onSave,
  onClose,
}: TimedExcludeDrawerProps) {
  const { t } = useTranslation("evidence-connectors");
  const [reason, setReason] = useState(initialReason);
  const [expiresOn, setExpiresOn] = useState<DateInputProps["value"]>(
    (initialExpiresOn || undefined) as DateInputProps["value"],
  );

  const today = todayUtc();
  const expiry = typeof expiresOn === "string" && isControlDate(expiresOn) ? expiresOn : "";

  const { showMissing, missingStatus } = useMissingInput(!reason.trim() ? ["reason", t("connectors.giveAReasonForTheExclusion")]
    : !expiry ? ["until", t("connectors.chooseTheLastDayTheExclusionCovers")]
      : expiry < today ? ["until", t("connectors.theExclusionMustCoverTodayOrA")] : null, isOpen);
  return (
    <FormDrawer
      size={size}
      isOpen={isOpen}
      title={editing ? t("connectors.changeExclusion") : t("connectors.excludeAdministrator")}
      submitLabel={editing ? t("connectors.saveExclusion") : t("connectors.exclude")}
      isSubmitting={busy}
      isDirty={reason.trim() !== initialReason.trim() || expiry !== initialExpiresOn}
      error={error || undefined}
      onMissing={showMissing}
      onSubmit={() => onSave(reason.trim(), expiry)}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.exclusion")} description={subtitle ?? t("connectors.listedWithYourReasonUntilTheEnd")}>
      {subject}
      <TextArea
        label={t("connectors.reason")} status={missingStatus("reason")}
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
      />
      <DateField
        label={t("connectors.excludedUntilUTC")} status={missingStatus("until")}
        value={expiresOn}
        onChange={setExpiresOn}
        isDisabled={busy}
        min={today as DateInputProps["min"]}
      />
      </FormSection>
    </FormDrawer>
  );
}
