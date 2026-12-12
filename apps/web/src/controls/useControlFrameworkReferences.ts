import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import {
  attachFrameworkReference,
  listFrameworkReferences,
  removeFrameworkReference,
  type FrameworkCitation,
  type FrameworkReference,
} from "./frameworkReferenceTransport";
import type { Control } from "./transport";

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
  const toast = useActionToast();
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
      const next = await listFrameworkReferences(access, id, before, withRequestTimeout(signal));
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
      const result = await attachFrameworkReference(access, id, revision, citation, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPage((previous) => previous && {
        ...previous, references: mergeReferences(previous.references, [result.reference]),
      });
      setFormOpen(false);
      toast.done(result.status === 201 ? "External reference saved." : "External reference already recorded.");
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleControl();
        setFormOpen(false);
      } else {
        setError("Could not save the external reference. Try again.");
      }
    });
  }

  function remove(reference: FrameworkReference) {
    if (!page || needsReload) return;
    void act(async (signal) => {
      await removeFrameworkReference(access, id, reference.id, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPage((previous) => previous && {
        ...previous,
        references: previous.references.filter((item) => item.id !== reference.id),
      });
      toast.done(`Removed ${reference.referenceCode}.`);
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 404) {
        setPage((previous) => previous && {
          ...previous,
          references: previous.references.filter((item) => item.id !== reference.id),
        });
        toast.done(`${reference.referenceCode} was already removed.`);
      } else {
        toast.failed(`Could not remove ${reference.referenceCode}.`, { retry: () => remove(reference) });
      }
    });
  }

  return {
    page, listStatus, formOpen, busy, error, load, save, remove,
    openForm: () => {
      if (needsReload || !page || reading.current || acting.current) return;
      setError("");
      setFormOpen(true);
    },
    closeForm: () => { if (!acting.current) setFormOpen(false); },
    reload: () => act(onReloadControl, () => setError("Could not load the current control revision.")),
  };
}
