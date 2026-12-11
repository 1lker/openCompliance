import { keepPreviousData, useQuery, type QueryKey } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";
import { withRequestTimeout } from "../shared/timeouts";
import { useScopeWithdrawal } from "./useScopeWithdrawal";

export type CursorPagedQueryStatus = "loading" | "ready" | "error" | "unavailable";

export type CursorPagedQueryOptions<T> = {
  /** Shared query-key prefix for every page in this session scope; changing it resets paging state. */
  family: QueryKey;
  /** Builds the exact query key for one page cursor (`null` for page 1). */
  pageKey: (cursor: string | null) => QueryKey;
  /** Reads one server page starting from `cursor` (`null` for page 1). */
  read: (cursor: string | null, signal: AbortSignal) => Promise<T>;
  /** Extracts the cursor for the following page (`null` when there are no more pages). */
  getNextCursor: (page: T) => string | null;
  /** Errors that withdraw the list as out of scope. Defaults to `isScopeFailure`. */
  isOutOfScope?: (error: unknown) => boolean;
  /** Optional cleanup invoked synchronously when cached pages are withdrawn (e.g. aborting mutation signals). */
  onWithdraw?: () => void;
};

type KeptPage<T> = {
  scope: string;
  cursor: string | null;
  data: T;
  at: number;
};

/**
 * One cursor-paged server list held in the query cache, one page at a time. Page n reads from the
 * cursor that ended page n - 1, keeping earlier cursors so Pagination can move back and forward.
 * While another page loads, and after a page fails, the last loaded page in this scope stays shown
 * under the error banner so Retry and Pagination remain in reach.
 *
 * Scope failures (mismatched workspace/member access, unreadable replies, 401/403/404) cancel and
 * remove the page on screen and the cached pages in `family` that nothing shows; another list in
 * `family` still on screen keeps its own page and reports its own failure. The list settles in
 * `unavailable` without calling `onAccessChange` automatically — `useQuerySessionScope` forwards
 * 401/403 from queries, while ControlScopeError settles in `unavailable` until the user manually
 * triggers "Recheck access".
 */
export function useCursorPagedQuery<T>({
  family,
  pageKey,
  read,
  getNextCursor,
  isOutOfScope,
  onWithdraw,
}: CursorPagedQueryOptions<T>) {
  const familyId = JSON.stringify(family);
  const [state, setState] = useState<{ scope: string; cursors: string[] }>({ scope: familyId, cursors: [] });

  if (state.scope !== familyId) {
    setState({ scope: familyId, cursors: [] });
  }

  const activeCursors = state.scope === familyId ? state.cursors : [];
  const cursor = activeCursors.at(-1) ?? null;

  const familyIdRef = useRef(familyId);
  familyIdRef.current = familyId;

  const queryKey = pageKey(cursor);
  const { withdrawn: outOfScope, withdraw, readByHand } = useScopeWithdrawal({
    queryKey, family, scope: familyId, isOutOfScope, onWithdraw,
  });

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(cursor, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: !outOfScope,
  });

  const queryRef = useRef(query);
  queryRef.current = query;

  const kept = useRef<KeptPage<T> | undefined>(undefined);
  if (outOfScope) {
    kept.current = undefined;
  } else if (query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { scope: familyId, cursor, data: query.data, at: query.dataUpdatedAt };
  }
  const failure = query.error;
  const keptForScope = kept.current?.scope === familyId ? kept.current : undefined;
  // A page that failed before it was ever read keeps the one read last in this scope.
  const shown = outOfScope
    ? undefined
    : query.data !== undefined && (!query.isPlaceholderData || keptForScope !== undefined)
      ? {
        data: query.data,
        at: query.dataUpdatedAt,
        cursor: query.isPlaceholderData ? (keptForScope?.cursor ?? cursor) : cursor,
      }
      : query.isError
        ? keptForScope
        : undefined;

  /** The page the open key read itself: not one shown while it loads, nor one kept after it failed. */
  const current = outOfScope || query.isPlaceholderData ? undefined : query.data;
  const nextCursor = current !== undefined ? getNextCursor(current) : null;
  const settled = !query.isPlaceholderData && !query.isFetching;
  const page = activeCursors.length + 1;
  const status: CursorPagedQueryStatus = outOfScope
    ? "unavailable"
    : query.isError
      ? "error"
      : shown
        ? "ready"
        : "loading";
  const { isFetching, refetch: refetchQuery } = query;

  /** Moves forward or back by page; ignored while a read is in flight so a cursor is never reused. */
  const goTo = useCallback((target: number) => {
    if (!settled) return;
    if (target > page && nextCursor !== null) {
      setState((existing) => ({
        scope: familyIdRef.current,
        cursors: [...(existing.scope === familyIdRef.current ? existing.cursors : []), nextCursor],
      }));
    } else if (target < page) {
      setState((existing) => ({
        scope: familyIdRef.current,
        cursors: (existing.scope === familyIdRef.current ? existing.cursors : []).slice(0, Math.max(0, target - 1)),
      }));
    }
  }, [nextCursor, page, settled]);

  const retry = useCallback(() => {
    if (!isFetching) readByHand(refetchQuery);
  }, [isFetching, readByHand, refetchQuery]);

  const refetch = useCallback(() => readByHand(queryRef.current.refetch), [readByHand]);

  const resetToFirstPage = useCallback(() => {
    setState({ scope: familyIdRef.current, cursors: [] });
  }, []);

  const updateKept = useCallback((targetCursor: string | null, updater: (existing: T) => T) => {
    if (kept.current && kept.current.scope === familyIdRef.current && kept.current.cursor === targetCursor) {
      const next = updater(kept.current.data);
      if (next !== kept.current.data) kept.current = { ...kept.current, data: next };
    }
  }, []);

  const setKept = useCallback((targetCursor: string | null, data: T, at = Date.now()) => {
    kept.current = { scope: familyIdRef.current, cursor: targetCursor, data, at };
  }, []);

  return {
    data: shown?.data,
    loadedAt: shown?.at,
    current,
    cursor,
    shownCursor: shown?.cursor ?? null,
    status,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    isFetching,
    page,
    hasMore: nextCursor !== null,
    settled,
    goTo,
    retry,
    refetch,
    withdraw,
    resetToFirstPage,
    updateKept,
    setKept,
  };
}
