import { useInfiniteQuery, useQueryClient, type InfiniteData, type QueryKey } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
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

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => read(pageParam, withRequestTimeout(signal)),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: !unavailable,
  });

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [keyHash]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    lifetime.current?.abort();
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    onAccessError?.(failure);
    return true;
  }, [onAccessError, queryClient]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure) rejectScope(failure);
  }, [failure, rejectScope]);

  const data = unavailable ? undefined : query.data;
  const page = useMemo<ScopePage<T> | undefined>(() => data && {
    items: data.pages.reduce<T[]>((items, next) => merge(items, next.items), []),
    nextBefore: data.pages[data.pages.length - 1]?.nextBefore ?? null,
  }, [data]);
  const status = unavailable
    ? "unavailable"
    : query.isFetchingNextPage || (query.isFetching && !data)
      ? "loading"
      : query.isError ? "error" : data ? "ready" : "loading";
  const busy = query.isFetching;

  return {
    page,
    status,
    /** Whether a read is in flight, the first page's refresh included, while `status` still says `ready`. */
    busy,
    load: (before: string | null = null) => {
      if (busy || unavailable) return;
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
