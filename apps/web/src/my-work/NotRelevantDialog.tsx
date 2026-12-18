import { useTranslation } from "react-i18next";
import { translate } from "../i18n/workspaceAdmin";
import { formatCount } from "../ui/format";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useRef, useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { FormDialog } from "../ui/overlay/Dialogs";

function validateJustification(value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes("\0")) return translate("myWork.task.explain");
  if (codePointLength(trimmed) > TEXT_MAX) return translate("myWork.task.limit", { limit: formatCount(TEXT_MAX) });
  return "";
}

/**
 * Asks program management for the written justification that closes a task as not relevant: default-width
 * form Dialog, required Reason field, ghost Cancel, primary Mark not relevant.
 */
export function NotRelevantDialog({ taskTitle, busy, error, onSubmit, onClose }: {
  taskTitle?: string;
  busy: boolean;
  error: string;
  onSubmit: (justification: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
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
      cancelLabel={t("cancel")}
      isOpen
      title={t("myWork.task.notRelevant")}
      subtitle={taskTitle}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("myWork.task.notRelevant")}
      isSubmitting={busy}
      isSubmitDisabled={busy}
      error={error || undefined}
      formRef={formRef}
    >
      <TextArea
        label={t("myWork.reason")}
        labelTooltip={t("myWork.task.reasonHint")}
        value={justification}
        onChange={setJustification}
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
