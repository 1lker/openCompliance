import { useInfiniteQuery, useQueryClient, type InfiniteData, type QueryKey } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ScopePage } from "../program-scope/transport";
import { isScopeFailure, merge } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { useScopeWithdrawal } from "./useScopeWithdrawal";

/** A page of records; a list that pages by number carries whether another page follows beside the items. */
type RecordsPage<T> = ScopePage<T> & { hasMore?: boolean };
type PagedData<T> = InfiniteData<RecordsPage<T>, string | null>;

/**
 * A newest-first, cursor-paged record list held in the query cache. A failed refetch or
 * older-page read keeps the records already shown; a scope failure withdraws the list.
 * With `serverOrder` the records keep the order the server sent them in (a list sorted by
 * something other than newest first) instead of being ordered newest first.
 */
export function usePagedRecordsQuery<T extends { id: string }>(
  queryKey: QueryKey,
  read: (before: string | null, signal: AbortSignal) => Promise<RecordsPage<T>>,
  onAccessError?: (failure: unknown) => void,
  { serverOrder = false }: { serverOrder?: boolean } = {},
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
  const page = useMemo<RecordsPage<T> | undefined>(() => data && {
    items: data.pages.reduce<T[]>((items, next) => (serverOrder ? appendUnique(items, next.items) : merge(items, next.items)), []),
    nextBefore: data.pages[data.pages.length - 1]?.nextBefore ?? null,
    hasMore: data.pages[data.pages.length - 1]?.hasMore,
  }, [data, serverOrder]);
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
      if (busy) return;
      readByHand(() => (before === null ? query.refetch() : query.fetchNextPage()));
    },
    rejectScope,
    /** Reads the list again after a write the server accepted, which shows the member's access is back. */
    reinstate: () => { if (outOfScope) setReinstated((count) => count + 1); },
    mutationSignal: () => busy ? undefined : lifetime.current?.signal,
    remember: (item: T) => queryClient.setQueryData<PagedData<T>>(queryKey, (current) => {
      if (!current) return current;
      // A sorted list keeps a record it already shows in its place.
      const inPlace = serverOrder && current.pages.some((entry) => entry.items.some(({ id }) => id === item.id));
      return {
        ...current,
        pages: current.pages.map((entry, index) => ({
          ...entry,
          items: inPlace
            ? entry.items.map((existing) => (existing.id === item.id ? item : existing))
            : [...entry.items.filter(({ id }) => id !== item.id), ...(index === 0 ? [item] : [])],
        })),
      };
    }),
  } as const;
}

function appendUnique<T extends { id: string }>(existing: T[], incoming: T[]): T[] {
  const seen = new Set(existing.map(({ id }) => id));
  return [...existing, ...incoming.filter(({ id }) => !seen.has(id))];
}
