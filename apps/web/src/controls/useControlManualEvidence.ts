import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listManualEvidence, recordManualEvidence, type EvidenceMetadata } from "./manualEvidenceTransport";
import { ControlApiError, type Control } from "./transport";
import { useActionToast } from "../ui/feedback";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(10_000)]);

export function useControlManualEvidence(
  access: WorkspaceAccess,
  { id, revision }: Control,
  needsReload: boolean,
  onAccessError: (failure: unknown) => boolean,
  onStaleControl: () => void,
  onReloadControl: (signal: AbortSignal) => Promise<unknown>,
) {
  const [page, setPage] = useState<Awaited<ReturnType<typeof listManualEvidence>>>();
  const [listBusy, setListBusy] = useState(true);
  const [listError, setListError] = useState(false);
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const listing = useRef<AbortController | null>(null);
  const action = useRef<AbortController | null>(null);
  const priorRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const load = useCallback(async (before: string | null = null) => {
    listing.current?.abort();
    const controller = new AbortController();
    listing.current = controller;
    const { signal } = controller;
    setListBusy(true);
    setListError(false);
    try {
      const next = await listManualEvidence(access, id, before, bounded(signal));
      if (signal.aborted) return;
      setPage((previous) => before && previous ? {
        ...next,
        evidence: [...previous.evidence, ...next.evidence.filter((item) => !previous.evidence.some((old) => old.id === item.id))],
      } : next);
    } catch (failure) {
      if (!signal.aborted && !onAccessError(failure)) setListError(true);
    } finally {
      if (!signal.aborted) setListBusy(false);
    }
  }, [access, id, onAccessError]);

  useEffect(() => {
    void load();
    return () => {
      listing.current?.abort();
      action.current?.abort();
    };
  }, [load]);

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
        const requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
        priorRequest.current = { key, id: requestId };
      }
      await recordManualEvidence(access, id, revision, metadata, priorRequest.current.id, bounded(signal));
      if (signal.aborted) return;
      setFormOpen(false);
      toast.done("Manual evidence recorded.");
      void load();
    }, (failure) => {
      if (failure instanceof ControlApiError && failure.status === 409) {
        if (failure.code === "revision_changed") {
          onStaleControl();
          setFormOpen(false);
          return;
        }
        if (failure.code === "request_id_reused") {
          setError("This request conflicts with saved evidence. Update the details or cancel.");
          return;
        }
      }
      setError("Could not record manual evidence. Try again.");
    });
  }

  return {
    page, listBusy, listError, load, formOpen, busy, error, openForm, closeForm, record,
    reload: () => act(onReloadControl, () => setError("Could not load the current control revision.")),
  };
}
