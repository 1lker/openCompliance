import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { formatCount } from "../ui/format";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { FormDialog } from "../ui/overlay/Dialogs";
import { approveSoc2Document, OwnRevisionError, type Soc2Document } from "./transport";
import { useDocumentWrite } from "./useDocumentWrite";

/** Approves the revision shown. Someone who wrote part of the text says that no one else approved it. */
export default function ApproveDialog({ access, document: liveDocument, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  document: Soc2Document;
  onClose: () => void;
  onSaved: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  // Held as opened: a read again in the background must not move the form on to a revision the approver has not read.
  const [document] = useState(liveDocument);
  const [isOwn, setIsOwn] = useState(document.editedByYou);
  const [singleOperator, setSingleOperator] = useState(false);
  const write = useDocumentWrite({
    onSaved,
    onAccessChange,
    onRefused: (failure) => {
      if (!(failure instanceof OwnRevisionError)) return false;
      setIsOwn(true);
      return true;
    },
  });
  const needsConfirmation = isOwn && !singleOperator;
  const { showMissing, missingStatus } = useMissingInput(needsConfirmation ? ["alone", t("approve.ownRevision")] : null);
  // The server found that the approver wrote part of the text: say so at once, not on the next press.
  const refusedStatus = needsConfirmation && !document.editedByYou
    ? { type: "error" as const, message: t("approve.ownRevision") } : undefined;
  const input = { expectedRevision: document.revision, singleOperator: isOwn && singleOperator };
  return (
    <FormDialog
      title={t("approve.title")}
      subtitle={document.title}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("approve.submit")}
      onClose={onClose}
      onSubmit={() => write.run(input, (_, signal) => approveSoc2Document(access, document.id, input, signal))}
      isSubmitting={write.busy}
      isDirty={singleOperator}
      error={write.error || undefined}
      onMissing={showMissing}
    >
      <Text>{t("approve.body", { revision: formatCount(document.revision) })}</Text>
      {isOwn && (
        <CheckboxInput label={t("approve.alone")} description={t("approve.aloneHint")} value={singleOperator}
          isDisabled={write.busy} status={missingStatus("alone") ?? refusedStatus} onChange={setSingleOperator} />
      )}
    </FormDialog>
  );
}
