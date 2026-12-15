import { TextArea } from "@astryxdesign/core/TextArea";
import { useRef, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";

function validateReason(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("\0")) return "Enter a reason for sending the fix back.";
  if (codePointLength(trimmed) > TEXT_MAX) return `Use ${TEXT_MAX.toLocaleString("en")} characters or fewer.`;
  return "";
}

export interface SendBackFixDialogProps {
  isOpen?: boolean;
  taskTitle?: string;
  busy: boolean;
  error: string;
  onSubmit: (reason: string) => void;
  onClose: () => void;
}

/**
 * Prompts program management for a required reason to send a recorded fix back to its assignee.
 * Validates on blur and submit (DESIGN.md 1.1 / 1.6 / 1.8): default-width form Dialog, required
 * Reason field, ghost Cancel, primary Send back.
 */
export function SendBackFixDialog({
  isOpen = true,
  taskTitle,
  busy,
  error,
  onSubmit,
  onClose,
}: SendBackFixDialogProps) {
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  const formRef = useRef<HTMLFormElement>(null);

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setReason("");
      setTouched(false);
    }
  }

  const reasonError = validateReason(reason);

  function submit() {
    if (busy) return;
    setTouched(true);
    if (reasonError) {
      formRef.current?.querySelector<HTMLTextAreaElement>("textarea")?.focus();
      return;
    }
    onSubmit(reason.trim());
  }

  return (
    <FormDialog
      isOpen={isOpen}
      title="Send fix back"
      subtitle={taskTitle}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Send back"
      isSubmitting={busy}
      isSubmitDisabled={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <TextArea
        label="Reason"
        description="Explain what needs to change. The returned fix and reason stay in the task history."
        value={reason}
        onChange={setReason}
        onBlur={() => setTouched(true)}
        maxLength={TEXT_MAX}
        rows={4}
        hasAutoFocus
        isDisabled={busy}
        status={touched && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}

export default SendBackFixDialog;
