import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import { formatCount } from "../../i18n/incidents-actions-registers";
import { withRegisterLocale } from "../../i18n/RegisterLocale";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { completeIncidentFollowUp } from "../transport";
import type { IncidentFollowUp } from "../types";
import { focusFirstInvalid, isValidOptionalText, MAX_TEXT_CHARS, trimText, useIncidentWrite } from "./formHelpers";

/** Marks one follow-up item of an incident's closing review completed, with an optional note. */
export function CompleteFollowUpDialog({
  access,
  incidentId,
  followUp,
  onClose,
  onCompleted,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incidentId: string;
  followUp: IncidentFollowUp;
  onClose: () => void;
  onCompleted: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [note, setNote] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"note"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function validateNote(): FieldProblem<"note"> | null {
    return isValidOptionalText(note, MAX_TEXT_CHARS)
      ? null
      : { field: "note", message: t("useUpToCharacters", { limit: formatCount(MAX_TEXT_CHARS) }) };
  }

  function submit() {
    if (write.busy) return;
    const next = validateNote();
    setProblem(next);
    if (next) {
      setFocusCount((count) => count + 1);
      return;
    }
    void write.run(
      (requestId, signal) => completeIncidentFollowUp(
        access,
        incidentId,
        followUp.id,
        requestId,
        trimText(note) || null,
        signal,
      ),
      () => onCompleted(),
      t("theFollowUpItemCouldNotBe"),
    );
  }

  return withRegisterLocale(
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("completeFollowUpItem")}
      subtitle={followUp.title}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("markCompleted")}
      isSubmitting={write.busy}
      error={write.error || undefined}
      formRef={formRef}
    >
      <TextArea
        label={t("completionNote")}
        labelTooltip={t("summarizeWhatWasDoneToCloseThis")}
        value={note}
        onChange={(value) => { setNote(value); setProblem(null); write.clearError(); }}
        onBlur={() => { if (note.trim()) setProblem(validateNote()); }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "note")}
      />
    </FormDialog>
  );
}
