import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useNumberedPages } from "../data/useNumberedPages";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { listManualEvidence, recordManualEvidence, type EvidenceMetadata } from "./manualEvidenceTransport";
import type { Control } from "./transport";
import { invalidateControlData } from "./useControlRegister";

const nextBeforeOf = (page: { nextBefore: string | null }) => page.nextBefore;

export function useControlManualEvidence(
  access: WorkspaceAccess,
  { id, revision }: Control,
  needsReload: boolean,
  onAccessError: (failure: unknown) => boolean,
  onStaleControl: () => void,
  onReloadControl: (signal: AbortSignal) => Promise<unknown>,
  onEvidenceChange?: () => void,
) {
  const { t } = useTranslation("controls-frameworks");
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [error, setError] = useState("");
  const action = useRef<AbortController | null>(null);
  const priorRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listManualEvidence(access, id, before, signal),
    [access, id],
  );
  const list = useNumberedPages(read, nextBeforeOf, onAccessError);
  const load = list.reload;

  useEffect(() => () => action.current?.abort(), []);

  function openForm() {
    if (needsReload) return;
    priorRequest.current = undefined;
    setError("");
    setFormOpen(true);
  }

  function closeForm() {
    if (action.current) return;
    setError("");
    setFormOpen(false);
  }

  async function act(run: (signal: AbortSignal) => Promise<unknown>, onFailure: (failure: unknown) => void) {
    if (action.current) return;
    const controller = new AbortController();
    action.current = controller;
    const { signal } = controller;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) onFailure(failure);
    } finally {
      if (action.current === controller) action.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }

  function record(metadata: EvidenceMetadata) {
    if (!formOpen || needsReload) return;
    return act(async (signal) => {
      const key = JSON.stringify(metadata);
      if (priorRequest.current?.key !== key) {
        priorRequest.current = { key, id: createRequestId() };
      }
      await recordManualEvidence(access, id, revision, metadata, priorRequest.current.id, withRequestTimeout(signal));
      if (signal.aborted) return;
      invalidateControlData(queryClient, access);
      setFormOpen(false);
      toast.done(t("manualEvidenceRecordedText"));
      void load();
      onEvidenceChange?.();
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 409) {
        if (failure.code === "revision_changed") {
          onStaleControl();
          setFormOpen(false);
          return;
        }
        if (failure.code === "request_id_reused") {
          setError(t("thisRequestConflictsWithSavedEvidenceUpdateThe"));
          return;
        }
      }
      setError(t("couldNotRecordManualEvidenceTryAgain"));
    });
  }

  return {
    page: list.data, listBusy: list.busy, listError: list.failedPage === 1, list, load, formOpen, busy, error, openForm, closeForm, record,
    reload: () => act(onReloadControl, () => setError(t("couldNotLoadTheCurrentControlRevision"))),
  };
}
