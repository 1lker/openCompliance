import { formatNumber } from "../i18n";
import { translate } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useRef, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";

function validateReason(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("\0")) return translate("remediation.enterReason");
  if (codePointLength(trimmed) > TEXT_MAX) return translate("remediation.maxCharacters", { limit: formatNumber(TEXT_MAX) });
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
  const { t } = useTranslation("security-operations");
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
      title={t("remediation.sendFixBack")}
      subtitle={taskTitle}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("remediation.sendBack")}
      isSubmitting={busy}
      isSubmitDisabled={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <TextArea
        label={t("common.reason")}
        value={reason}
        onChange={setReason}
        hasAutoFocus
        // Focus can leave while the dialog opens; an empty field is only wrong once something was typed or sent.
        onBlur={() => setTouched((before) => before || reason !== "")}
        maxLength={TEXT_MAX}
        rows={4}
        isDisabled={busy}
        status={touched && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDialog>
  );
}
