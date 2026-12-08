import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";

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
  /** Errors that withdraw the whole feature's cached pages as out of scope. Defaults to `isScopeFailure`. */
  isOutOfScope?: (error: unknown) => boolean;
  /** Optional cleanup invoked synchronously when cached pages are withdrawn (e.g. aborting mutation signals). */
  onWithdraw?: () => void;
};

/** Whether a failure is an authentication or role refusal that the session boundary must handle. */
export function isAuthFailure(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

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
 * remove every cached page in `family` and settle in `unavailable` without calling `onAccessChange`
 * automatically — `useQuerySessionScope` forwards 401/403 from queries, while ControlScopeError
 * settles in `unavailable` until the user manually triggers "Recheck access".
 */
export function useCursorPagedQuery<T>({
  family,
  pageKey,
  read,
  getNextCursor,
  isOutOfScope = isScopeFailure,
  onWithdraw,
}: CursorPagedQueryOptions<T>) {
  const queryClient = useQueryClient();
  const familyId = JSON.stringify(family);
  const [state, setState] = useState<{ scope: string; cursors: string[]; unavailable: boolean }>({
    scope: familyId,
    cursors: [],
    unavailable: false,
  });

  if (state.scope !== familyId) {
    setState({ scope: familyId, cursors: [], unavailable: false });
  }

  const activeCursors = state.scope === familyId ? state.cursors : [];
  const activeUnavailable = state.scope === familyId && state.unavailable;
  const cursor = activeCursors.at(-1) ?? null;

  const familyRef = useRef(family);
  familyRef.current = family;
  const familyIdRef = useRef(familyId);
  familyIdRef.current = familyId;
  const onWithdrawRef = useRef(onWithdraw);
  onWithdrawRef.current = onWithdraw;

  const query = useQuery({
    queryKey: pageKey(cursor),
    queryFn: ({ signal }) => read(cursor, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: !activeUnavailable,
  });

  const queryRef = useRef(query);
  queryRef.current = query;

  const kept = useRef<KeptPage<T> | undefined>(undefined);
  if (!activeUnavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { scope: familyId, cursor, data: query.data, at: query.dataUpdatedAt };
  }
  const withdrawnScope = useRef<string | undefined>(undefined);

  const withdraw = useCallback(() => {
    withdrawnScope.current = familyIdRef.current;
    onWithdrawRef.current?.();
    kept.current = undefined;
    setState((current) =>
      current.scope === familyIdRef.current && current.unavailable
        ? current
        : {
          scope: familyIdRef.current,
          cursors: current.scope === familyIdRef.current ? current.cursors : [],
          unavailable: true,
        },
    );
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    // Remove inactive pages immediately; the active page is removed in the passive effect below
    // once useQuery's own effect has applied `enabled: false` to its observer, so removing it does
    // not kick off a second fetch.
    queryClient.removeQueries({ queryKey: familyRef.current, type: "inactive" });
  }, [queryClient]);

  const failure = query.error;
  const failureOutOfScope = failure !== null && isOutOfScope(failure);
  useLayoutEffect(() => {
    if (activeUnavailable || !failureOutOfScope) return;
    withdraw();
  }, [activeUnavailable, failureOutOfScope, withdraw]);

  // Runs after useQuery's passive effect has disabled the observer (`enabled: false`), safely
  // purging the active page as well without triggering another read.
  useEffect(() => {
    if (!activeUnavailable) return;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
  }, [activeUnavailable, queryClient]);

  useEffect(() => () => {
    if (withdrawnScope.current === familyIdRef.current) {
      queryClient.removeQueries({ queryKey: familyRef.current });
    }
  }, [queryClient]);

  const outOfScope = activeUnavailable || failureOutOfScope;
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
        unavailable: existing.scope === familyIdRef.current && existing.unavailable,
      }));
    } else if (target < page) {
      setState((existing) => ({
        scope: familyIdRef.current,
        cursors: (existing.scope === familyIdRef.current ? existing.cursors : []).slice(0, Math.max(0, target - 1)),
        unavailable: existing.scope === familyIdRef.current && existing.unavailable,
      }));
    }
  }, [nextCursor, page, settled]);

  const retry = useCallback(() => {
    if (!outOfScope && !isFetching) void refetchQuery();
  }, [isFetching, outOfScope, refetchQuery]);

  const refetch = useCallback(() => {
    void queryRef.current.refetch();
  }, []);

  const resetToFirstPage = useCallback(() => {
    setState((existing) => ({
      scope: familyIdRef.current,
      cursors: [],
      unavailable: existing.scope === familyIdRef.current && existing.unavailable,
    }));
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
