import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ControlScopeError } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import type { ScopePage } from "./transport";

export function merge<T extends { id: string }>(existing: T[], incoming: T[]) {
  const records = new Map([...existing, ...incoming].map((item) => [item.id, item]));
  return [...records.values()].sort((left, right) => Number(BigInt(right.id) - BigInt(left.id)));
}

/** A failure that means this list is out of the caller's scope: never retried, the list is withdrawn. */
export function isScopeFailure(failure: unknown) {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
}

/** Reads a register page by page; a `null` reader waits (for example while navigation is verified). */
export function useScopeRecords<T extends { id: string }>(
  read: ((before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>) | null,
  onAccessError: (failure: unknown) => void,
) {
  const [page, setPage] = useState<ScopePage<T>>();
  // The reader whose read produced `page`.
  const [pageReader, setPageReader] = useState<{ read: typeof read }>({ read: null });
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef(false);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    lifetime.current?.abort();
    setPage(undefined);
    setStatus("unavailable");
    onAccessError(failure);
    return true;
  }, [onAccessError]);

  const load = useCallback(async (before: string | null = null) => {
    const signal = lifetime.current?.signal;
    if (!read || !signal || signal.aborted || pending.current) return;
    pending.current = true;
    setStatus("loading");
    try {
      const next = await read(before, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPage((current) => before && current ? { ...next, items: merge(current.items, next.items) } : next);
      setPageReader({ read });
      setStatus("ready");
    } catch (failure) {
      if (!signal.aborted && !rejectScope(failure)) setStatus("error");
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }, [read, rejectScope]);

  useLayoutEffect(() => {
    if (!read) return;
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = false;
    void load();
    return () => controller.abort();
  }, [load, read]);

  return {
    page, status, load, rejectScope,
    /** Whether `page` was read by the current reader rather than by one a new search or filter replaced. */
    isPageCurrent: pageReader.read === read,
    mutationSignal: () => pending.current ? undefined : lifetime.current?.signal,
    remember: (item: T) => setPage((current) => current && { ...current, items: merge(current.items, [item]) }),
    forget: (id: string) => setPage((current) => current && { ...current, items: current.items.filter((item) => item.id !== id) }),
  };
}
