import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type ReactNode } from "react";
import { isControlDate } from "../controls/transport";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";

const DEFAULT_SUBTITLE = "Listed with your reason until the end of the last day, UTC, and not evaluated.";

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
  subtitle = DEFAULT_SUBTITLE,
  busy,
  error,
  subject,
  onSave,
  onClose,
}: TimedExcludeDrawerProps) {
  const [reason, setReason] = useState(initialReason);
  const [expiresOn, setExpiresOn] = useState<DateInputProps["value"]>(
    (initialExpiresOn || undefined) as DateInputProps["value"],
  );

  const today = todayUtc();
  const expiry = typeof expiresOn === "string" && isControlDate(expiresOn) ? expiresOn : "";
  const disabledReason = !reason.trim()
    ? "Give a reason for the exclusion."
    : !expiry
      ? "Choose the last day the exclusion covers."
      : expiry < today
        ? "The exclusion must cover today or a later day."
        : undefined;

  return (
    <FormDrawer
      size={size}
      isOpen={isOpen}
      title={editing ? "Change exclusion" : "Exclude administrator"}
      subtitle={subtitle}
      submitLabel={editing ? "Save exclusion" : "Exclude"}
      isSubmitting={busy}
      isDirty={reason.trim() !== initialReason.trim() || expiry !== initialExpiresOn}
      error={error || undefined}
      disabledReason={disabledReason}
      onSubmit={() => onSave(reason.trim(), expiry)}
      onClose={onClose}
    >
      {subject}
      <TextArea
        label="Reason"
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
      />
      <DateField
        label="Excluded until (UTC)"
        value={expiresOn}
        onChange={setExpiresOn}
        isDisabled={busy}
        min={today as DateInputProps["min"]}
      />
    </FormDrawer>
  );
}
