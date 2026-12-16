import { formatNumber } from "../i18n";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState, type ComponentProps, type ReactNode } from "react";
import { isControlDate } from "../controls/transport";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormDialog } from "../ui/overlay/Dialogs";

type DateValue = ComponentProps<typeof DateField>["value"];

/**
 * Gives the selected requests one new due date, today or later in UTC; the earlier date and the reason are kept with each
 * request and in Activity. A run over many requests shows its `progress`; once it stopped part of the way (`resume`), the
 * fields keep what it ran with and the button continues it.
 */
export default function DueDateDialog({ subtitle, count, busy, error, progress, resume = false, onCancel, onConfirm }: {
  subtitle: string;
  count: number;
  busy: boolean;
  error: string;
  progress?: ReactNode;
  resume?: boolean;
  onCancel: () => void;
  onConfirm: (input: { dueOn: string; reason: string }) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [today] = useState(() => new Date().toISOString().slice(0, 10));
  const [dueOn, setDueOn] = useState<DateValue>();
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const trimmed = trimProgramText(reason);
  const dueError = !isControlDate(dueOn) ? t("evidence.enterAValidUTCDueDate")
    : dueOn < today ? t("evidence.chooseTodayOrALaterUTCDate") : "";
  const reasonError = !trimmed || trimmed.includes("\0") ? t("evidence.enterTheReasonForTheNewDue")
    : codePointLength(trimmed) > TEXT_MAX ? t("evidence.useUpToCharacters", { value: formatNumber(TEXT_MAX) }) : "";

  function submit() {
    setSubmitted(true);
    if (!busy && !dueError && !reasonError && isControlDate(dueOn)) onConfirm({ dueOn, reason: trimmed });
  }

  return (
    <FormDialog
      isOpen
      title={t("evidence.changeDueDate")}
      subtitle={subtitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={resume ? t("evidence.continue") : count > 1 ? t("evidence.changeDueDates", { value: formatNumber(count) }) : t("evidence.changeDueDate")}
      isSubmitting={busy}
      error={error || undefined}
    >
      <DateField label={t("evidence.newDueDateUTC")} value={dueOn} onChange={setDueOn} isDisabled={busy || resume}
        status={submitted && dueError ? { type: "error", message: dueError } : undefined} />
      <TextArea label={t("evidence.reason")} value={reason} onChange={setReason} isDisabled={busy || resume}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
      {progress}
    </FormDialog>
  );
}
