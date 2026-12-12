import { useInfiniteQuery, useQueryClient, type InfiniteData, type QueryKey } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ScopePage } from "../program-scope/transport";
import { isScopeFailure, merge } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { useScopeWithdrawal } from "./useScopeWithdrawal";

/**
 * A newest-first, cursor-paged record list held in the query cache. A failed refetch or
 * older-page read keeps the records already shown; a scope failure withdraws the list.
 */
export function usePagedRecordsQuery<T extends { id: string }, P extends ScopePage<T> = ScopePage<T>>(
  queryKey: QueryKey,
  read: (before: string | null, signal: AbortSignal) => Promise<P>,
  onAccessError?: (failure: unknown) => void,
) {
  const queryClient = useQueryClient();
  const lifetime = useRef<AbortController | null>(null);
  const keyHash = JSON.stringify(queryKey);
  /** Counts the times the list was reinstated: each one starts a new lifetime and lifts the withdrawal. */
  const [reinstated, setReinstated] = useState(0);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [keyHash, reinstated]);

  const { withdrawn: outOfScope, withdraw, readByHand } = useScopeWithdrawal({
    queryKey,
    scope: String(reinstated),
    onWithdraw: (failure) => {
      lifetime.current?.abort();
      onAccessError?.(failure);
    },
  });

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => read(pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: !outOfScope,
  });

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    withdraw(failure);
    return true;
  }, [withdraw]);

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
    pages: data?.pages,
    loadedAt,
    status,
    /** Whether a read is in flight, the first page's refresh included, while `status` still says `ready`. */
    busy,
    load: (before: string | null = null) => {
      if (busy) return;
      readByHand(() => (before === null ? query.refetch() : query.fetchNextPage()));
    },
    rejectScope,
    /** Reads the list again after a write the server accepted, which shows the member's access is back. */
    reinstate: () => { if (outOfScope) setReinstated((count) => count + 1); },
    mutationSignal: () => busy ? undefined : lifetime.current?.signal,
    remember: (item: T) => queryClient.setQueryData<InfiniteData<P, string | null>>(queryKey, (current) => current && {
      ...current,
      pages: current.pages.map((entry, index) => ({
        ...entry,
        items: [...entry.items.filter(({ id }) => id !== item.id), ...(index === 0 ? [item] : [])],
      })),
    }),
  } as const;
}
