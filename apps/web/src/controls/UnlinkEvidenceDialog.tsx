import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { requestControlPayload } from "./transport";
import { invalidateAfterCheckUnlink, invalidateAfterDocumentPin } from "./useDocumentPinAction";

/** Evidence linked to a control, by the ID of its link: a pinned document version or a check. */
export type LinkedEvidence =
  | { kind: "document"; id: string; title: string; documentId: string; version: number }
  | { kind: "check"; id: string; title: string };

const collections = { document: "document-pins", check: "evidence-links" };

/** The menu entry that opens the dialog. */
export function unlinkItem(label: string, onClick: () => void) {
  return { label, variant: "destructive" as const, onClick };
}

/** Takes one document or check linked by mistake off a control. */
export function UnlinkEvidenceDialog({ access, controlId, evidence, onAccessError, onClose, onUnlinked }: {
  access: WorkspaceAccess;
  controlId: string;
  evidence: LinkedEvidence;
  onAccessError: (failure: unknown) => boolean;
  onClose: () => void;
  onUnlinked: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const { mutate, isPending, isError } = useMutation({
    mutationFn: async () => {
      const path = `/api/controls/${encodeURIComponent(controlId)}/${collections[evidence.kind]}/${encodeURIComponent(evidence.id)}`;
      try {
        await requestControlPayload(path, access, { method: "DELETE", signal: withRequestTimeout() });
      } catch (failure) {
        // Somebody else unlinked it first: what was asked for is done.
        if (apiErrorCode(failure) !== "link_already_ended") throw failure;
      }
    },
    onSuccess: () => {
      if (evidence.kind === "document") invalidateAfterDocumentPin(queryClient, access, evidence, [controlId]);
      else invalidateAfterCheckUnlink(queryClient, access, [controlId]);
      toast.done(t("unlinkedEvidence1", { value: evidence.title }));
      onUnlinked();
    },
    onError: (failure) => { if (!isAuthError(failure)) onAccessError(failure); },
  });
  return (
    <ConfirmDialog
      onClose={onClose}
      title={t("confirmUnlinkEvidence", { value: evidence.title })}
      description={t("unlinkEvidenceConsequence")}
      actionLabel={t("unlinkEvidence")}
      error={isError ? t("couldNotUnlinkEvidence") : undefined}
      isBusy={isPending}
      onConfirm={() => mutate()}
    />
  );
}
