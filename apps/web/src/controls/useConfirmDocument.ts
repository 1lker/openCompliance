import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { confirmDocumentPin } from "./documentPinsTransport";
import { invalidateAfterDocumentPin } from "./useDocumentPinAction";

/** A linked document whose control changed since, and the control revision the member confirms it for. */
export type DocumentToConfirm = { pinId: string; title: string; documentId: string; version: number; revision: number };

/** Records that a document linked before its control changed still fits. */
export function useConfirmDocument(access: WorkspaceAccess, controlId: string, onAccessError: (failure: unknown) => boolean, onConfirmed: () => void) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const { mutate, isPending } = useMutation({
    mutationFn: ({ pinId, revision }: DocumentToConfirm) => confirmDocumentPin(access, controlId, pinId, revision),
    onSuccess: (_, document) => {
      invalidateAfterDocumentPin(queryClient, access, document, [controlId]);
      toast.done(t("documentConfirmed1", { value: document.title }));
      onConfirmed();
    },
    onError: (failure) => {
      // Not found names the control or its document: reading the lists again tells which is gone.
      const isMissing = failure instanceof ApiError && failure.status === 404;
      if (isAuthError(failure) || (!isMissing && onAccessError(failure))) return;
      const hasChanged = apiErrorCode(failure) === "revision_changed";
      toast.failed(t(hasChanged ? "controlChangedAgain" : "couldNotConfirmDocument"));
      if (hasChanged || isMissing) onConfirmed();
    },
  });
  return { confirm: mutate, isConfirming: isPending };
}
