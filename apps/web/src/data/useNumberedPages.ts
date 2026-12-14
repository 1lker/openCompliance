import { useCallback, useEffect, useRef, useState } from "react";
import { withRequestTimeout } from "../shared/timeouts";

type Shown<P> = { data: P; trail: Array<string | null> };

/**
 * One page at a time of a cursor-paged list that a record section reads itself, for `RecordPages`. Page n is read from
 * the cursor that ended page n - 1, and the cursors read so far are kept, so Previous reads the page before it again.
 * While another page loads, and after it fails, the page read last stays on screen; `retry` reads the failed page
 * again. `reload` reads the first page, as after a write. `read` and `onFailure` must keep their identity between
 * renders: a new `read` reads the first page again.
 */
export function useNumberedPages<P>(
  read: (before: string | null, signal: AbortSignal) => Promise<P>,
  nextOf: (page: P) => string | null,
  /** Returns true when it handled the failure itself (the list is out of the viewer's scope): no failure is shown. */
  onFailure: (failure: unknown) => boolean,
) {
  const [shown, setShown] = useState<Shown<P>>();
  const [busy, setBusy] = useState(true);
  const [failed, setFailed] = useState<{ before: string | null; trail: Array<string | null> } | null>(null);
  const listing = useRef<AbortController | null>(null);
  const shownRef = useRef(shown);
  shownRef.current = shown;

  const readPage = useCallback(async (before: string | null, trail: Array<string | null>) => {
    listing.current?.abort();
    const controller = new AbortController();
    listing.current = controller;
    const { signal } = controller;
    setBusy(true);
    setFailed(null);
    try {
      const data = await read(before, withRequestTimeout(signal));
      if (signal.aborted) return;
      setShown({ data, trail });
    } catch (failure) {
      if (!signal.aborted && !onFailure(failure)) setFailed({ before, trail });
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }, [read, onFailure]);

  const reload = useCallback(() => readPage(null, [null]), [readPage]);

  useEffect(() => {
    void reload();
    return () => listing.current?.abort();
  }, [reload]);

  const goTo = useCallback((target: number) => {
    const current = shownRef.current;
    if (!current || target < 1) return;
    const at = current.trail.length;
    if (target === at + 1) {
      const next = nextOf(current.data);
      if (next !== null) void readPage(next, [...current.trail, next]);
    } else if (target < at) {
      const trail = current.trail.slice(0, target);
      void readPage(trail[target - 1] ?? null, trail);
    }
  }, [nextOf, readPage]);

  const retry = useCallback(() => {
    if (failed) void readPage(failed.before, failed.trail);
    else void reload();
  }, [failed, readPage, reload]);

  const add = useCallback((holds: (data: P) => boolean, change: (data: P) => P) => {
    const current = shownRef.current;
    if (current && holds(current.data)) setShown({ ...current, data: change(current.data) });
    else void reload();
  }, [reload]);

  const replace = useCallback((holds: (data: P) => boolean, change: (data: P) => P) => {
    const current = shownRef.current;
    if (current && holds(current.data)) setShown({ ...current, data: change(current.data) });
  }, []);

  const remove = useCallback((change: (data: P) => P, isEmpty: (data: P) => boolean) => {
    const current = shownRef.current;
    if (!current) return;
    const data = change(current.data);
    setShown({ ...current, data });
    if (current.trail.length > 1 && isEmpty(data)) {
      const trail = current.trail.slice(0, -1);
      void readPage(trail.at(-1) ?? null, trail);
    }
  }, [readPage]);

  const clear = useCallback(() => {
    listing.current?.abort();
    setShown(undefined);
    setFailed(null);
    setBusy(false);
  }, []);

  return {
    /** The page on screen; while another page loads or after it failed, the page read last. */
    data: shown?.data,
    busy,
    /** The number of the page on screen, 1-based. */
    page: shown?.trail.length ?? 1,
    hasMore: shown ? nextOf(shown.data) !== null : false,
    /** The number of the page that could not be read, or null. */
    failedPage: failed ? failed.trail.length : null,
    goTo,
    retry,
    reload,
    /**
     * Shows a record the server created, in a list read newest first. The page on screen changes in place when it
     * `holds` the record already; otherwise rows move between pages, so the first page, where the record is, is read
     * again instead of the page on screen taking an extra row.
     */
    add,
    /**
     * Shows a record the server already held, which it answered with 200 and which can be of any age: no row moved, so
     * the page on screen changes in place when it holds the record, and otherwise stays exactly as it is, with its
     * page number and cursors, and nothing is read.
     */
    replace,
    /**
     * Changes the page on screen after a delete the server accepted. A page past the first that is left with no rows
     * reads the page before it again, so no empty page sits above the pager while earlier pages hold rows.
     */
    remove,
    /** Withdraws the page on screen and stops the read in flight, as when the list leaves the viewer's scope. */
    clear,
  };
}
