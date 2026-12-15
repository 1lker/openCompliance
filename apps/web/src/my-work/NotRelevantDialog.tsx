import { TextArea } from "@astryxdesign/core/TextArea";
import { useRef, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";

function validateJustification(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("\0")) return "Enter why this does not apply.";
  if (codePointLength(trimmed) > TEXT_MAX) return `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.`;
  return "";
}

/**
 * Asks program management for the written justification that closes a task as not relevant: default-width
 * form Dialog, required Justification field, ghost Cancel, primary Mark not relevant.
 */
export function NotRelevantDialog({ taskTitle, busy, error, onSubmit, onClose }: {
  taskTitle?: string;
  busy: boolean;
  error: string;
  onSubmit: (justification: string) => void;
  onClose: () => void;
}) {
  const [justification, setJustification] = useState("");
  const [touched, setTouched] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const fieldError = validateJustification(justification);

  function submit() {
    if (busy) return;
    setTouched(true);
    if (fieldError) {
      formRef.current?.querySelector<HTMLTextAreaElement>("textarea")?.focus();
      return;
    }
    onSubmit(justification.trim());
  }

  return (
    <FormDialog
      isOpen
      title="Mark as not relevant"
      subtitle={taskTitle}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Mark not relevant"
      isSubmitting={busy}
      isSubmitDisabled={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <TextArea
        label="Justification"
        description="Auditors read this with the task. It stays in the task's record."
        value={justification}
        onChange={setJustification}
        onBlur={() => setTouched(true)}
        maxLength={TEXT_MAX}
        rows={4}
        hasAutoFocus
        isDisabled={busy}
        status={touched && fieldError ? { type: "error", message: fieldError } : undefined}
      />
    </FormDialog>
  );
}

export default NotRelevantDialog;
