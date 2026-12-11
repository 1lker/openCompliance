import { useInfiniteQuery, useQueryClient, type InfiniteData, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ScopePage } from "../program-scope/transport";
import { isScopeFailure, merge } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";

type PagedData<T> = InfiniteData<ScopePage<T>, string | null>;

/**
 * A newest-first, cursor-paged record list held in the query cache. A failed refetch or
 * older-page read keeps the records already shown; a scope failure withdraws the list.
 */
export function usePagedRecordsQuery<T extends { id: string }>(
  queryKey: QueryKey,
  read: (before: string | null, signal: AbortSignal) => Promise<ScopePage<T>>,
  onAccessError?: (failure: unknown) => void,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const keyHash = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const onAccessErrorRef = useRef(onAccessError);
  onAccessErrorRef.current = onAccessError;
  const unavailableRef = useRef(false);
  const withdrawnKeyRef = useRef<QueryKey | null>(null);

  const cachedError = queryClient.getQueryState(queryKey)?.error;
  const cachedScopeFailure = cachedError != null && isScopeFailure(cachedError) ? cachedError : null;

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => read(pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: !unavailable && cachedScopeFailure === null,
  });

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [keyHash]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    if (unavailableRef.current) return true;
    unavailableRef.current = true;
    lifetime.current?.abort();
    withdrawnKeyRef.current = keyRef.current;
    setUnavailable(true);
    // Cancel in-flight reads now; purge in the passive effect below (or unmount cleanup) once
    // useInfiniteQuery's observer has applied `enabled: false`, so removal never refetches page 1.
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    onAccessErrorRef.current?.(failure);
    return true;
  }, [queryClient]);

  const failure = query.error ?? cachedScopeFailure;
  const failureOutOfScope = failure !== null && isScopeFailure(failure);
  useLayoutEffect(() => {
    if (unavailable || !failureOutOfScope) return;
    rejectScope(failure);
  }, [failure, failureOutOfScope, rejectScope, unavailable]);

  // Runs after useInfiniteQuery's passive effect has disabled the observer (`enabled: false`),
  // safely purging the active query without triggering a page-1 refetch.
  useEffect(() => {
    if (!unavailable) return;
    const targetKey = withdrawnKeyRef.current;
    if (!targetKey) return;
    withdrawnKeyRef.current = null;
    void queryClient.cancelQueries({ queryKey: targetKey, exact: true });
    queryClient.removeQueries({ queryKey: targetKey, exact: true });
  }, [unavailable, queryClient]);

  useEffect(() => () => {
    if (withdrawnKeyRef.current) {
      const targetKey = withdrawnKeyRef.current;
      withdrawnKeyRef.current = null;
      queryClient.removeQueries({ queryKey: targetKey, exact: true });
    }
  }, [queryClient]);

  const outOfScope = unavailable || failureOutOfScope;
  const data = outOfScope ? undefined : query.data;
  const page = useMemo<ScopePage<T> | undefined>(() => data && {
    items: data.pages.reduce<T[]>((items, next) => merge(items, next.items), []),
    nextBefore: data.pages[data.pages.length - 1]?.nextBefore ?? null,
  }, [data]);
  const status = outOfScope
    ? "unavailable"
    : query.isFetchingNextPage || (query.isFetching && !data)
      ? "loading"
      : query.isError ? "error" : data ? "ready" : "loading";
  const busy = query.isFetching;
  const loadedAt = data && query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined;

  return {
    page,
    loadedAt,
    status,
    /** Whether a read is in flight, the first page's refresh included, while `status` still says `ready`. */
    busy,
    load: (before: string | null = null) => {
      if (busy || outOfScope || unavailableRef.current) return;
      void (before === null ? query.refetch() : query.fetchNextPage());
    },
    rejectScope,
    mutationSignal: () => busy ? undefined : lifetime.current?.signal,
    remember: (item: T) => queryClient.setQueryData<PagedData<T>>(queryKey, (current) => current && {
      ...current,
      pages: current.pages.map((entry, index) => ({
        ...entry,
        items: [...entry.items.filter(({ id }) => id !== item.id), ...(index === 0 ? [item] : [])],
      })),
    }),
  } as const;
}
