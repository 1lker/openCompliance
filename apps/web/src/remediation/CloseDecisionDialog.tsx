import { formatNumber } from "../i18n";
import { translate } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useRef, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";

function validateNote(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("\0")) return translate("remediation.enterNote");
  if (codePointLength(trimmed) > TEXT_MAX) return translate("remediation.maxCharacters", { limit: formatNumber(TEXT_MAX) });
  return "";
}

export interface CloseDecisionDialogProps {
  isOpen?: boolean;
  taskTitle?: string;
  busy: boolean;
  error: string;
  onSubmit: (note: string) => void;
  onClose: () => void;
}

/**
 * Prompts program management for a required written note to close a remediation task by decision.
 * Validates on blur and submit: default-width form Dialog, required Closure note field, ghost
 * Cancel, primary Close task.
 */
export function CloseDecisionDialog({
  isOpen = true,
  taskTitle,
  busy,
  error,
  onSubmit,
  onClose,
}: CloseDecisionDialogProps) {
  const { t } = useTranslation("security-operations");
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  const formRef = useRef<HTMLFormElement>(null);

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setNote("");
      setTouched(false);
    }
  }

  const noteError = validateNote(note);

  function submit() {
    if (busy) return;
    setTouched(true);
    if (noteError) {
      formRef.current?.querySelector<HTMLTextAreaElement>("textarea")?.focus();
      return;
    }
    onSubmit(note.trim());
  }

  return (
    <FormDialog
      isOpen={isOpen}
      title={t("remediation.closeByDecision")}
      subtitle={taskTitle}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("remediation.closeTask")}
      isSubmitting={busy}
      isSubmitDisabled={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <TextArea
        label={t("remediation.closureNote")}
        value={note}
        onChange={setNote}
        hasAutoFocus
        // Focus can leave while the dialog opens; an empty field is only wrong once something was typed or sent.
        onBlur={() => setTouched((before) => before || note !== "")}
        maxLength={TEXT_MAX}
        rows={4}
        isDisabled={busy}
        status={touched && noteError ? { type: "error", message: noteError } : undefined}
      />
    </FormDialog>
  );
}
