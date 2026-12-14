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
  const [today] = useState(() => new Date().toISOString().slice(0, 10));
  const [dueOn, setDueOn] = useState<DateValue>();
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const trimmed = trimProgramText(reason);
  const dueError = !isControlDate(dueOn) ? "Enter a valid UTC due date."
    : dueOn < today ? "Choose today or a later UTC date." : "";
  const reasonError = !trimmed || trimmed.includes("\0") ? "Enter the reason for the new due date."
    : codePointLength(trimmed) > TEXT_MAX ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.` : "";

  function submit() {
    setSubmitted(true);
    if (!busy && !dueError && !reasonError && isControlDate(dueOn)) onConfirm({ dueOn, reason: trimmed });
  }

  return (
    <FormDialog
      isOpen
      title="Change due date"
      subtitle={subtitle}
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={resume ? "Continue" : count > 1 ? `Change ${count} due dates` : "Change due date"}
      isSubmitting={busy}
      error={error || undefined}
    >
      <DateField label="New due date (UTC)" value={dueOn} onChange={setDueOn} isDisabled={busy || resume}
        status={submitted && dueError ? { type: "error", message: dueError } : undefined} />
      <TextArea label="Reason" value={reason} onChange={setReason} isDisabled={busy || resume}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
      {progress}
    </FormDialog>
  );
}
