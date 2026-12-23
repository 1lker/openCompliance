import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import { withRegisterLocale } from "../../i18n/RegisterLocale";
import { apiErrorCode } from "../../shared/apiError";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { approveIncidentExercise } from "../transport";
import type { IncidentDetail } from "../types";
import { MAX_TEXT_CHARS, trimText, useIncidentWrite } from "./formHelpers";

/** Records the approval of a closed exercise by a member other than its owner, with an optional note. */
export function ApproveExerciseDialog({ access, incident: current, onStale, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  incident: Pick<IncidentDetail, "id" | "reference" | "title" | "updatedAt">;
  /** The record changed since the dialog opened: reads it again beneath the dialog. */
  onStale: () => void;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // The page reads the record again while the dialog is open; the approval stays on the version it was opened with.
  const [incident] = useState(current);
  const [stale, setStale] = useState(false);
  const [note, setNote] = useState("");
  const write = useIncidentWrite(onAccessChange);

  function submit() {
    if (write.busy || stale) return;
    void write.run(
      (requestId, signal) => approveIncidentExercise(access, incident, requestId, trimText(note) || null, signal),
      (response) => onSaved(response.incident, t("exerciseApproved")),
      t("theExerciseCouldNotBeApproved"),
      (failure) => {
        if (apiErrorCode(failure) !== "revision_changed") return false;
        setStale(true);
        onStale();
        return true;
      },
    );
  }

  return withRegisterLocale(
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("approveExercise")}
      subtitle={`${incident.reference} · ${incident.title}`}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("approve")}
      isSubmitting={write.busy}
      isSubmitDisabled={stale}
      error={stale ? t("shell-home:savedChanges.decideAgain") : write.error || undefined}
    >
      <TextArea
        label={t("approvalNote")}
        labelTooltip={t("approvalCoversResultsAndCorrectiveActions")}
        value={note}
        onChange={(value) => { setNote(value); write.clearError(); }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
      />
    </FormDialog>,
  );
}
