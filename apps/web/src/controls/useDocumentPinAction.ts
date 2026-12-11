import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { retentionKeys } from "../evidence-retention/queries";
import { sessionScopeKey } from "../shared/access";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { pinDocumentVersion, type DocumentPin, type PinChoice } from "./documentPinsTransport";
import { listControlRevisions, type Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";

/** Why a pin was refused, as the end of a sentence. */
function pinRefusal(failure: unknown): string {
  switch (apiErrorCode(failure)) {
    case "revision_changed": return "the control changed. Retry to pin to the current revision.";
    case "evidence_tombstoned": return "that document version was deleted under retention and cannot be pinned.";
    case "request_id_reused": return "this pin conflicts with one already saved. Try again.";
  }
  if (failure instanceof ApiError && failure.status === 404) return "that document version is no longer available.";
  if (failure instanceof ApiError && failure.status === 403) return "your role cannot pin evidence to this control.";
  return "the document could not be pinned. Try again.";
}

/** The one message for a refused pin; after an upload it says the file was kept. */
export function pinFailureMessage(failure: unknown, afterUpload: boolean): string {
  const refusal = pinRefusal(failure);
  return afterUpload
    ? `The document was uploaded, but ${refusal}`
    : `${refusal.charAt(0).toUpperCase()}${refusal.slice(1)}`;
}

/** Everything a pinned version changes: the control's evidence, the version's retention holders and the activity log. */
export function invalidateAfterDocumentPin(queryClient: QueryClient, access: WorkspaceAccess, pin: Pick<DocumentPin, "documentId" | "version">) {
  invalidateControlData(queryClient, access);
  void queryClient.invalidateQueries({
    queryKey: retentionKeys.recordStatus(access, "uploaded_documents", `${pin.documentId}:v${pin.version}`),
  });
  void queryClient.invalidateQueries({ queryKey: ["workspace-activity", ...sessionScopeKey(access)] });
}

/**
 * The one way to pin a document version to a control. A retry of the same pin keeps its request
 * ID, so the server answers it with the pin it already made. When the control changed, it reads
 * the current revision so a retry pins to that. A 404 is reported as the document version that is
 * gone, unless reading the control again shows the control is the one missing.
 */
export function useDocumentPinAction({ access, control, onAccessError, onPinned }: {
  access: WorkspaceAccess;
  control: Pick<Control, "id" | "revision">;
  onAccessError: (failure: unknown) => boolean;
  onPinned: (pin: DocumentPin) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);
  const requestId = useRef<{ key: string; id: string } | null>(null);
  const currentRevision = useRef<number | null>(null);
  const onAccessErrorRef = useRef(onAccessError);
  onAccessErrorRef.current = onAccessError;
  const onPinnedRef = useRef(onPinned);
  onPinnedRef.current = onPinned;

  useEffect(() => () => controller.current?.abort(), []);

  const clear = useCallback(() => {
    controller.current?.abort();
    setBusy(false);
    setError("");
  }, []);

  /** Reads the control again: the revision a retry pins to, or that the control itself is gone. */
  async function recheckControl(signal: AbortSignal): Promise<boolean> {
    try {
      const { revisions } = await listControlRevisions(access, control.id, null, withRequestTimeout(signal));
      const latest = revisions[0]?.revision;
      if (latest !== undefined && latest > control.revision) currentRevision.current = latest;
      return false;
    } catch (failure) {
      return !signal.aborted && onAccessErrorRef.current(failure);
    }
  }

  async function pin(choice: PinChoice, { afterUpload = false }: { afterUpload?: boolean } = {}) {
    if (busy) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    const revision = Math.max(currentRevision.current ?? 0, control.revision);
    const key = JSON.stringify([control.id, revision, choice.documentId, choice.version, choice.evidenceOn]);
    if (requestId.current?.key !== key) requestId.current = { key, id: createRequestId("pin") };
    setBusy(true);
    setError("");
    try {
      const pinned = await pinDocumentVersion(access, control.id, revision, choice, requestId.current.id,
        withRequestTimeout(current.signal));
      if (current.signal.aborted) return;
      requestId.current = null;
      currentRevision.current = null;
      invalidateAfterDocumentPin(queryClient, access, pinned);
      toast.done(`${pinned.documentTitle}, version ${pinned.version}, pinned.`);
      onPinnedRef.current(pinned);
    } catch (failure) {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessErrorRef.current(failure);
        return;
      }
      if (!(failure instanceof ApiError) && onAccessErrorRef.current(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") requestId.current = null;
      const recheck = code === "revision_changed" || (failure instanceof ApiError && failure.status === 404);
      if (recheck && await recheckControl(current.signal)) return;
      if (current.signal.aborted) return;
      setError(pinFailureMessage(failure, afterUpload));
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return { busy, error, pin, clear };
}
