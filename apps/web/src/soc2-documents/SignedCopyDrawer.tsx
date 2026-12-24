import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { DocumentVersionPickerFields, useDocumentVersionPicker } from "../controls/DocumentVersionPicker";
import type { ApiError } from "../shared/apiError";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { addSoc2SignedCopy, type Soc2Document } from "./transport";
import { useDocumentWrite } from "./useDocumentWrite";

/**
 * DESIGN.md pattern 2 (create form): keeps the signed file as evidence. The file is uploaded to Evidence documents, or
 * chosen from there, and linked to the approved revision it is the signed copy of.
 */
export default function SignedCopyDrawer({ access, document, revision: liveRevision, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  document: Soc2Document;
  /** The approved revision the file is the signed copy of. A newer draft may stand beside it. */
  revision: number;
  onClose: () => void;
  onSaved: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  // Held as opened: a new approval must not move the file on to a revision it is not the signed copy of.
  const [revision] = useState(liveRevision);
  const container = useRef<HTMLDivElement>(null);
  const picker = useDocumentVersionPicker(true, access, onAccessChange, { initialMode: "upload", choosesOwner: true });
  const write = useDocumentWrite({ onSaved, onAccessChange });

  async function submit() {
    const choice = picker.mode === "upload" ? await picker.uploadAndSelect() : picker.selectedChoice;
    if (!choice) return;
    const input = { revision, documentId: choice.documentId, documentVersion: choice.version };
    write.run(input, (_, signal) => addSoc2SignedCopy(access, document.id, input, signal));
  }

  const isBusy = write.busy || picker.uploading;
  return (
    <FormDrawer
      title={t("signed.add")}
      subtitle={`${document.title} · ${t("revision.number", { revision: formatCount(revision) })}`}
      size="wide"
      onClose={() => { if (!isBusy) onClose(); }}
      onSubmit={picker.uploadUnavailable ? undefined : () => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={picker.uploadUnavailable ? undefined : t("signed.submit")}
      isSubmitting={isBusy}
      isSubmitDisabled={picker.isSubmitDisabled}
      disabledReason={picker.disabledReason}
      onMissing={picker.showMissing}
      isDirty={picker.isDirty}
      error={write.error || picker.uploadError || undefined}
    >
      <FormSection>
        <DocumentVersionPickerFields picker={picker} containerRef={container} isDisabled={write.busy} />
      </FormSection>
    </FormDrawer>
  );
}
