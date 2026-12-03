import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { attachFrameworkReference, listFrameworkReferences, type FrameworkCitation, type FrameworkReference } from "./frameworkReferenceTransport";
import { ControlApiError, type Control } from "./transport";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(10_000)]);

function mergeReferences(existing: FrameworkReference[], incoming: FrameworkReference[]) {
  const byId = new Map([...existing, ...incoming].map((reference) => [reference.id, reference]));
  return [...byId.values()].sort((left, right) => Number(BigInt(right.id) - BigInt(left.id)));
}

export function useControlFrameworkReferences(
  access: WorkspaceAccess,
  { id, revision }: Control,
  needsReload: boolean,
  onAccessError: (failure: unknown) => boolean,
  onStaleControl: () => void,
  onReloadControl: (signal: AbortSignal) => Promise<unknown>,
) {
  const [page, setPage] = useState<Awaited<ReturnType<typeof listFrameworkReferences>>>();
  const [listStatus, setListStatus] = useState<"loading" | "ready" | "error">("loading");
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const lifetime = useRef<AbortController | null>(null);
  const reading = useRef(false);
  const acting = useRef(false);

  const handleAccessError = useCallback((failure: unknown) => {
    if (!onAccessError(failure)) return false;
    lifetime.current?.abort();
    setPage(undefined);
    setFormOpen(false);
    return true;
  }, [onAccessError]);

  const load = useCallback(async (before: string | null = null) => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || reading.current || acting.current) return;
    reading.current = true;
    setListStatus("loading");
    try {
      const next = await listFrameworkReferences(access, id, before, bounded(signal));
      if (signal.aborted) return;
      setPage((previous) => before && previous
        ? { ...next, references: mergeReferences(previous.references, next.references) }
        : next);
      setListStatus("ready");
    } catch (failure) {
      if (!signal.aborted && !handleAccessError(failure)) setListStatus("error");
    } finally {
      if (!signal.aborted) reading.current = false;
    }
  }, [access, id, handleAccessError]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    reading.current = false;
    acting.current = false;
    void load();
    return () => controller.abort();
  }, [load]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, onFailure: (failure: unknown) => void) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || acting.current || reading.current) return;
    acting.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted && !handleAccessError(failure)) onFailure(failure);
    } finally {
      if (!signal.aborted) {
        acting.current = false;
        setBusy(false);
      }
    }
  }

  function save(citation: FrameworkCitation) {
    if (!formOpen || !page || needsReload) return;
    void act(async (signal) => {
      const result = await attachFrameworkReference(access, id, revision, citation, bounded(signal));
      if (signal.aborted) return;
      setPage((previous) => previous && {
        ...previous, references: mergeReferences(previous.references, [result.reference]),
      });
      setFormOpen(false);
      setConfirmation(result.status === 201 ? "Framework reference saved." : "Framework reference already recorded.");
    }, (failure) => {
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleControl();
        setFormOpen(false);
      } else {
        setError("Could not save the framework reference. Try again.");
      }
    });
  }

  return {
    page, listStatus, formOpen, busy, error, confirmation, load, save,
    openForm: () => {
      if (needsReload || !page || reading.current || acting.current) return;
      setError("");
      setConfirmation("");
      setFormOpen(true);
    },
    closeForm: () => { if (!acting.current) setFormOpen(false); },
    reload: () => act(onReloadControl, () => setError("Could not load the current control revision.")),
  };
}
