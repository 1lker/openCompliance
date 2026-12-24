import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ControlScopeError } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import type { ScopePage } from "./transport";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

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
  const pageRef = useRef(page);
  pageRef.current = page;

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessError(failure);
    const withdrawn = closeAfterRefusal(failure, () => {
      lifetime.current?.abort();
      setPage(undefined);
      setStatus("unavailable");
    });
    // The records stay behind the form that holds the refusal, and a read that met it is over.
    if (!withdrawn) setStatus(pageRef.current ? "ready" : "error");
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

/**
 * Cursor-paged register reader for `Pagination`: replaces one page at a time, keeps earlier cursors
 * so Previous/Next move cleanly across pages, and preserves the last loaded page on transient errors.
 */
export function usePagedScopeRecords<T extends { id: string }>(
  read: ((before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>) | null,
  onAccessError: (failure: unknown) => void,
) {
  const [page, setPage] = useState<ScopePage<T>>();
  const [pageReader, setPageReader] = useState<{ read: typeof read }>({ read: null });
  const [cursors, setCursors] = useState<Array<string | null>>([null]);
  const [failedRequest, setFailedRequest] = useState<{ before: string | null; nextCursors: Array<string | null> } | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef(false);
  const cursorsRef = useRef(cursors);
  cursorsRef.current = cursors;
  const pageRef = useRef(page);
  pageRef.current = page;

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessError(failure);
    const withdrawn = closeAfterRefusal(failure, () => {
      lifetime.current?.abort();
      setPage(undefined);
      setFailedRequest(null);
      setStatus("unavailable");
    });
    // The page stays behind the form that holds the refusal, and a read that met it is over.
    if (!withdrawn) setStatus(pageRef.current ? "ready" : "error");
    return true;
  }, [onAccessError]);

  const loadPage = useCallback(async (before: string | null, nextCursors: Array<string | null>) => {
    const signal = lifetime.current?.signal;
    if (!read || !signal || signal.aborted || pending.current) return;
    pending.current = true;
    setStatus("loading");
    try {
      const next = await read(before, withRequestTimeout(signal));
      if (signal.aborted) return;
      setPage(next);
      setPageReader({ read });
      setCursors(nextCursors);
      setFailedRequest(null);
      setStatus("ready");
    } catch (failure) {
      if (!signal.aborted && !rejectScope(failure)) {
        setFailedRequest({ before, nextCursors });
        setStatus("error");
      }
    } finally {
      if (!signal.aborted) pending.current = false;
    }
  }, [read, rejectScope]);

  const load = useCallback(async (before: string | null = null) => {
    await loadPage(before, before === null ? [null] : [...cursorsRef.current, before]);
  }, [loadPage]);

  const retry = useCallback(() => {
    if (failedRequest) {
      void loadPage(failedRequest.before, failedRequest.nextCursors);
      return;
    }
    const currentCursors = cursorsRef.current;
    void loadPage(currentCursors.at(-1) ?? null, currentCursors);
  }, [failedRequest, loadPage]);

  const goTo = useCallback((target: number) => {
    const currentCursors = cursorsRef.current;
    const currentPage = currentCursors.length;
    if (pending.current || target < 1 || target === currentPage) return;
    if (target === currentPage + 1) {
      const nextCursor = pageRef.current?.nextBefore ?? null;
      if (nextCursor === null) return;
      void loadPage(nextCursor, [...currentCursors, nextCursor]);
    } else if (target < currentPage) {
      const sliced = currentCursors.slice(0, target);
      void loadPage(sliced.at(-1) ?? null, sliced);
    }
  }, [loadPage]);

  useLayoutEffect(() => {
    if (!read) return;
    const controller = new AbortController();
    lifetime.current = controller;
    pending.current = false;
    setCursors([null]);
    setFailedRequest(null);
    void loadPage(null, [null]);
    return () => controller.abort();
  }, [loadPage, read]);

  const isPageCurrent = pageReader.read === read;
  const pageNumber = isPageCurrent ? cursors.length : 1;
  const hasMore = isPageCurrent && (page?.nextBefore ?? null) !== null;
  const settled = status !== "loading" && isPageCurrent;

  return {
    page,
    status,
    load,
    retry,
    goTo,
    pageNumber,
    hasMore,
    settled,
    failedOnOlderPage: Boolean(failedRequest && failedRequest.before !== null),
    rejectScope,
    isPageCurrent,
    mutationSignal: () => pending.current ? undefined : lifetime.current?.signal,
    remember: (item: T) => setPage((current) => current && { ...current, items: merge(current.items, [item]) }),
    /**
     * Shows records the server created, in a list read newest first. The page on screen changes in place when it holds
     * them already; otherwise rows move between pages, so the first page, where they are, is read again instead of the
     * page on screen taking extra rows.
     */
    add: (items: T[]) => {
      const current = pageRef.current;
      if (items.length === 0) return;
      if (current && items.every((item) => current.items.some(({ id }) => id === item.id))) {
        setPage({ ...current, items: merge(current.items, items) });
      } else {
        void loadPage(null, [null]);
      }
    },
    /**
     * Shows records the server already held, which it answered with 200 and which can be of any age: no row moved, so
     * the page on screen changes in place for the ones it holds and otherwise stays exactly as it is, with its page
     * number and cursors, and nothing is read.
     */
    replace: (items: T[]) => {
      const current = pageRef.current;
      const held = current ? items.filter((item) => current.items.some(({ id }) => id === item.id)) : [];
      if (current && held.length > 0) setPage({ ...current, items: merge(current.items, held) });
    },
    /**
     * Takes a record off the page on screen after a delete the server accepted. When that leaves a page past the first
     * with no rows, the page before it is read again, so no empty page sits above the pager while earlier pages hold rows.
     */
    forget: (id: string) => {
      const current = pageRef.current;
      if (!current) return;
      const items = current.items.filter((item) => item.id !== id);
      const trail = cursorsRef.current;
      if (items.length === 0 && current.items.length > 0 && trail.length > 1) {
        setPage(undefined);
        void loadPage(trail.at(-2) ?? null, trail.slice(0, -1));
      } else {
        setPage({ ...current, items });
      }
    },
  };
}
