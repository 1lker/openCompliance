import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { ScopePage } from "./transport";

export const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(10_000)]);

export function merge<T extends { id: string }>(existing: T[], incoming: T[]) {
  const records = new Map([...existing, ...incoming].map((item) => [item.id, item]));
  return [...records.values()].sort((left, right) => Number(BigInt(right.id) - BigInt(left.id)));
}

/** A failure that means this list is out of the caller's scope: never retried, the list is withdrawn. */
export function isScopeFailure(failure: unknown) {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
}

export function useScopeRecords<T extends { id: string }>(
  read: (before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>,
  onAccessError: (failure: unknown) => void,
) {
  const [page, setPage] = useState<ScopePage<T>>();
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
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setStatus("loading");
    try {
      const next = await read(before, bounded(signal));
      if (signal.aborted) return;
      setPage((current) => before && current ? { ...next, items: merge(current.items, next.items) } : next);
      setStatus("ready");
    } catch (failure) {
      if (!signal.aborted && !rejectScope(failure)) setStatus("error");
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }, [read, rejectScope]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = false;
    void load();
    return () => controller.abort();
  }, [load]);

  return {
    page, status, load, rejectScope,
    mutationSignal: () => pending.current ? undefined : lifetime.current?.signal,
    remember: (item: T) => setPage((current) => current && { ...current, items: merge(current.items, [item]) }),
  };
}
