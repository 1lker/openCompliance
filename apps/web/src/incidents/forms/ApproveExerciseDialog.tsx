import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../../api";
import { withRegisterLocale } from "../../i18n/RegisterLocale";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { approveIncidentExercise } from "../transport";
import type { IncidentDetail } from "../types";
import { MAX_TEXT_CHARS, trimText, useIncidentWrite } from "./formHelpers";

/** Records the approval of a closed exercise by a member other than its owner, with an optional note. */
export function ApproveExerciseDialog({ access, incident, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  incident: Pick<IncidentDetail, "id" | "reference" | "title">;
  onClose: () => void;
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [note, setNote] = useState("");
  const write = useIncidentWrite(onAccessChange);

  function submit() {
    if (write.busy) return;
    void write.run(
      (requestId, signal) => approveIncidentExercise(access, incident.id, requestId, trimText(note) || null, signal),
      (response) => onSaved(response.incident, t("exerciseApproved")),
      t("theExerciseCouldNotBeApproved"),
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
      error={write.error || undefined}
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
