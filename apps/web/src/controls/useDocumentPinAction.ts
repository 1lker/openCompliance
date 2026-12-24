import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { useMutation, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { recordLinkFor } from "../activity/recordLinks";
import type { WorkspaceAccess } from "../api";
import { precheckKey } from "../evidence-documents/prechecks";
import { retentionKeys } from "../evidence-retention/queries";
import { sessionScopeKey } from "../shared/access";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { pinDocumentVersion, type DocumentPin, type PinChoice } from "./documentPinsTransport";
import { invalidateRequestsCoveredByEvidence } from "./invalidateCoveredRequests";
import { listControlRevisions, type Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";

/** Why a pin was refused, as the end of a sentence. */
function pinRefusal(failure: unknown): string {
  switch (apiErrorCode(failure)) {
    case "revision_changed": return translate("theControlChangedRetryToPinToThe");
    case "evidence_tombstoned": return translate("thatDocumentVersionWasDeletedUnderRetentionAnd");
    case "evidence_date_after_upload": return translate("theEvidenceDateCanTBeLaterThan");
    case "request_id_reused": return translate("thisPinConflictsWithOneAlreadySavedTry");
  }
  if (failure instanceof ApiError && failure.status === 404) return translate("thatDocumentVersionIsNoLongerAvailable");
  return translate("theDocumentCouldNotBePinnedTryAgain");
}

/** The one message for a refused pin; after an upload it says the file was kept. */
export function pinFailureMessage(failure: unknown, afterUpload: boolean): string {
  const refusal = pinRefusal(failure);
  return afterUpload
    ? translate("theDocumentWasUploadedBut1", { value: refusal })
    : `${refusal.charAt(0).toUpperCase()}${refusal.slice(1)}`;
}

/** What unlinking a check changes: the control's evidence, the requests it covered and the activity log. */
export function invalidateAfterCheckUnlink(queryClient: QueryClient, access: WorkspaceAccess, controlIds: Iterable<string>) {
  invalidateControlData(queryClient, access);
  invalidateRequestsCoveredByEvidence(queryClient, access, controlIds);
  void queryClient.invalidateQueries({ queryKey: ["workspace-activity", ...sessionScopeKey(access)] });
}

/**
 * Everything a version pinned or unlinked changes: the control's evidence, the evidence requests that evidence now covers (their
 * details, the evidence register and My work), the version's retention holders, the AI notes on the document and the
 * activity log.
 */
export function invalidateAfterDocumentPin(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  pin: Pick<DocumentPin, "documentId" | "version">,
  controlIds: Iterable<string>,
) {
  invalidateAfterCheckUnlink(queryClient, access, controlIds);
  void queryClient.invalidateQueries({
    queryKey: retentionKeys.recordStatus(access, "uploaded_documents", `${pin.documentId}:v${pin.version}`),
  });
  void queryClient.invalidateQueries({ queryKey: precheckKey(access, pin.documentId) });
}

/** A control named on a `pin` call, with the title the confirmation names it by. */
export type DocumentPinTarget = Pick<Control, "id" | "revision" | "title">;

/**
 * The one way to pin a document version to a control. A retry of the same pin keeps its request
 * ID, so the server answers it with the pin it already made. When the control changed, it reads
 * the current revision so a retry pins to that. A 404 is reported as the document version that is
 * gone, unless reading the control again shows the control is the one missing. A 401 or 403 goes
 * to the session, as every refused write does: its check tells a session or role that changed in
 * another tab from a refusal, while the open drawer keeps what it uploaded.
 *
 * Without `control`, each `pin` names its controls and pins to them in turn. A refusal stops there,
 * and a retry of the same choice goes on from that control, so no control is pinned twice.
 */
export function useDocumentPinAction({ access, control, onAccessError, onPinned }: {
  access: WorkspaceAccess;
  /** The control every pin goes to; leave it out where each `pin` names its controls. */
  control?: Pick<Control, "id" | "revision">;
  onAccessError: (failure: unknown) => boolean;
  /** Called once every control has the pin, with the last pin made. */
  onPinned: (pin: DocumentPin) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const { mutateAsync: sendPin } = useMutation({
    mutationFn: ({ target, revision, choice, requestId: id, signal }: {
      target: string; revision: number; choice: PinChoice; requestId: string; signal: AbortSignal;
    }) => pinDocumentVersion(access, target, revision, choice, id, withRequestTimeout(signal)),
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);
  const requestId = useRef<{ key: string; id: string } | null>(null);
  const currentRevision = useRef<{ controlId: string; revision: number } | null>(null);
  const made = useRef<{ key: string; pins: Map<string, DocumentPin> } | null>(null);
  const onAccessErrorRef = useRef(onAccessError);
  onAccessErrorRef.current = onAccessError;
  const onPinnedRef = useRef(onPinned);
  onPinnedRef.current = onPinned;

  useEffect(() => () => controller.current?.abort(), []);

  const clear = useCallback(() => {
    controller.current?.abort();
    made.current = null;
    setBusy(false);
    setError("");
  }, []);

  /** Reads the control again: the revision a retry pins to, or that the control itself is gone. */
  async function recheckControl(target: Pick<Control, "id" | "revision">, signal: AbortSignal): Promise<boolean> {
    try {
      const { revisions } = await listControlRevisions(access, target.id, null, withRequestTimeout(signal));
      const latest = revisions[0]?.revision;
      if (latest !== undefined && latest > target.revision) currentRevision.current = { controlId: target.id, revision: latest };
      return false;
    } catch (failure) {
      return !signal.aborted && onAccessErrorRef.current(failure);
    }
  }

  function confirmPinned(pinned: DocumentPin, controls: readonly DocumentPinTarget[] | undefined) {
    const named = t("pinnedVersion", { value: pinned.documentTitle, second: pinned.version });
    if (!controls) {
      toast.done(`${named}.`);
      return;
    }
    const only = controls.length === 1 ? controls[0] : undefined;
    const href = only ? recordLinkFor("control", only.id)?.href : undefined;
    toast.done(only ? t("pinTarget", { value: named, second: only.title }) : t("pinTargets", { value: named, second: formatCount(controls.length) }), href ? { href } : undefined);
  }

  async function pin(choice: PinChoice, { afterUpload = false, controls }: {
    afterUpload?: boolean;
    /** Pins to each of these controls in turn, instead of the hook's `control`. */
    controls?: readonly DocumentPinTarget[];
  } = {}) {
    const targets = controls ?? (control ? [control] : []);
    if (busy || targets.length === 0) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    const choiceKey = JSON.stringify([choice.documentId, choice.version, choice.evidenceOn]);
    if (made.current?.key !== choiceKey) made.current = { key: choiceKey, pins: new Map() };
    const pins = made.current.pins;
    setBusy(true);
    setError("");
    try {
      let pinned: DocumentPin | undefined;
      for (const target of targets) {
        pinned = pins.get(target.id);
        if (pinned) continue;
        const known = currentRevision.current;
        const revision = Math.max(known?.controlId === target.id ? known.revision : 0, target.revision);
        const key = JSON.stringify([target.id, revision, choice.documentId, choice.version, choice.evidenceOn]);
        if (requestId.current?.key !== key) requestId.current = { key, id: createRequestId("pin") };
        try {
          pinned = await sendPin({ target: target.id, revision, choice, requestId: requestId.current.id, signal: current.signal });
        } catch (failure) {
          if (current.signal.aborted) return;
          if (pins.size > 0) invalidateAfterDocumentPin(queryClient, access, choice, pins.keys());
          if (isAuthError(failure)) return;
          if (!(failure instanceof ApiError) && onAccessErrorRef.current(failure)) return;
          const code = apiErrorCode(failure);
          if (code === "request_id_reused") requestId.current = null;
          const recheck = code === "revision_changed" || (failure instanceof ApiError && failure.status === 404);
          if (recheck && await recheckControl(target, current.signal)) return;
          if (current.signal.aborted) return;
          setError(pinFailureMessage(failure, afterUpload));
          return;
        }
        if (current.signal.aborted) return;
        pins.set(target.id, pinned);
        requestId.current = null;
        if (currentRevision.current?.controlId === target.id) currentRevision.current = null;
      }
      if (!pinned) return;
      made.current = null;
      invalidateAfterDocumentPin(queryClient, access, pinned, pins.keys());
      confirmPinned(pinned, controls);
      onPinnedRef.current(pinned);
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return { busy, error, pin, clear };
}
