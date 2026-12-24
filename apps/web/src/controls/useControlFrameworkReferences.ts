import { useTranslation } from "react-i18next";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useNumberedPages } from "../data/useNumberedPages";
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
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

const nextBeforeOf = (page: { nextBefore: string | null }) => page.nextBefore;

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
  const { t } = useTranslation("controls-frameworks");
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const lifetime = useRef<AbortController | null>(null);
  const acting = useRef(false);
  const clearList = useRef<() => void>(() => undefined);

  const handleAccessError = useCallback((failure: unknown) => {
    if (!onAccessError(failure)) return false;
    closeAfterRefusal(failure, () => {
      lifetime.current?.abort();
      clearList.current();
      setFormOpen(false);
    });
    return true;
  }, [onAccessError]);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listFrameworkReferences(access, id, before, signal),
    [access, id],
  );
  const list = useNumberedPages(read, nextBeforeOf, handleAccessError);
  clearList.current = list.clear;
  const { data: page } = list;
  const reading = list.busy;

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    acting.current = false;
    return () => controller.abort();
  }, [access, id]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, onFailure: (failure: unknown) => void) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || acting.current || reading) return;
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
      // A 200 moves no rows: the page on screen keeps its place, and a reference it does not hold is not read for.
      const show = result.status === 201 ? list.add : list.replace;
      show(
        (shown) => shown.references.some((reference) => reference.id === result.reference.id),
        (shown) => ({ ...shown, references: mergeReferences(shown.references, [result.reference]) }),
      );
      setFormOpen(false);
      toast.done(result.status === 201 ? t("externalReferenceSaved") : t("externalReferenceAlreadyRecorded"));
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleControl();
        setFormOpen(false);
      } else {
        setError(t("couldNotSaveTheExternalReferenceTryAgain"));
      }
    });
  }

  function forget(reference: FrameworkReference) {
    list.remove(
      (shown) => ({ ...shown, references: shown.references.filter((item) => item.id !== reference.id) }),
      (shown) => shown.references.length === 0,
    );
  }

  function remove(reference: FrameworkReference) {
    if (!page || needsReload) return;
    void act(async (signal) => {
      await removeFrameworkReference(access, id, reference.id, withRequestTimeout(signal));
      if (signal.aborted) return;
      forget(reference);
      toast.done(t("removed1", { value: reference.referenceCode }));
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 404) {
        forget(reference);
        toast.done(t("recordWasAlreadyRemoved", { value: reference.referenceCode }));
      } else {
        toast.failed(t("couldNotRemove1", { value: reference.referenceCode }), { retry: () => remove(reference) });
      }
    });
  }

  return {
    page,
    listStatus: reading ? "loading" as const : list.failedPage === 1 ? "error" as const : "ready" as const,
    list, formOpen, busy, error, save, remove,
    openForm: () => {
      if (needsReload || !page || reading || acting.current) return;
      setError("");
      setFormOpen(true);
    },
    closeForm: () => { if (!acting.current) setFormOpen(false); },
    reload: () => act(onReloadControl, () => setError(t("couldNotLoadTheCurrentControlRevision"))),
  };
}
