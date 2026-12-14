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
 *
 * With `numbered` the list shows one page at a time for `RecordPages`: `page` holds the page
 * on screen, `goTo` moves to the page before or after it, and a page read once is shown again
 * from the cache. While the next page loads, and after it fails, the page read last stays on
 * screen with `pageFailed` set, and `retryPage` reads the failed page again.
 */
export function usePagedRecordsQuery<T extends { id: string }>(
  queryKey: QueryKey,
  read: (before: string | null, signal: AbortSignal) => Promise<RecordsPage<T>>,
  onAccessError?: (failure: unknown) => void,
  { serverOrder = false, numbered = false }: { serverOrder?: boolean; numbered?: boolean } = {},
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
  // The page a numbered list was asked to show, 0-based; a new key starts again on the first page.
  const [wanted, setWanted] = useState({ key: keyHash, index: 0 });
  const wantedIndex = wanted.key === keyHash ? wanted.index : 0;
  const loadedPages = data?.pages.length ?? 0;
  // A page that is still being read, or that failed, leaves the page read last on screen.
  const shownIndex = Math.max(0, Math.min(wantedIndex, loadedPages - 1));
  const page = useMemo<RecordsPage<T> | undefined>(() => {
    if (!data) return undefined;
    if (numbered) {
      const shown = data.pages[shownIndex];
      return shown && {
        items: serverOrder ? appendUnique([], shown.items) : merge([], shown.items),
        nextBefore: shown.nextBefore,
        hasMore: shown.hasMore,
      };
    }
    return {
      items: data.pages.reduce<T[]>((items, next) => (serverOrder ? appendUnique(items, next.items) : merge(items, next.items)), []),
      nextBefore: data.pages[data.pages.length - 1]?.nextBefore ?? null,
      hasMore: data.pages[data.pages.length - 1]?.hasMore,
    };
  }, [data, numbered, serverOrder, shownIndex]);
  const nextPageError = numbered && query.isFetchNextPageError;
  const status = outOfScope
    ? "unavailable"
    : (query.isFetchingNextPage && !numbered) || (query.isFetching && !data)
      ? "loading"
      : query.isError && !nextPageError ? "error" : data ? "ready" : "loading";
  const busy = query.isFetching;
  const loadedAt = data && query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined;
  const { hasNextPage, fetchNextPage } = query;

  const goTo = useCallback((target: number) => {
    const index = target - 1;
    if (busy || index < 0 || index === shownIndex) return;
    if (index < loadedPages) {
      setWanted({ key: keyHash, index });
    } else if (index === loadedPages && index === shownIndex + 1 && hasNextPage) {
      setWanted({ key: keyHash, index });
      readByHand(() => fetchNextPage());
    }
  }, [busy, fetchNextPage, hasNextPage, keyHash, loadedPages, readByHand, shownIndex]);

  return {
    page,
    loadedAt,
    status,
    /** Whether a read is in flight, the first page's refresh included, while `status` still says `ready`. */
    busy,
    /** For a numbered list: the page on screen, 1-based. */
    pageNumber: shownIndex + 1,
    /** For a numbered list: a page follows the one on screen, read already or still to read. */
    hasNext: shownIndex < loadedPages - 1 || (page?.nextBefore ?? null) !== null,
    /** For a numbered list: the page asked for could not be read, and the page read last is still on screen. */
    pageFailed: nextPageError && wantedIndex >= loadedPages,
    goTo,
    /** For a numbered list: reads the page that failed again. */
    retryPage: () => {
      if (!busy) readByHand(() => fetchNextPage());
    },
    load: (before: string | null = null) => {
      if (busy) return;
      readByHand(() => (before === null ? query.refetch() : query.fetchNextPage()));
    },
    rejectScope,
    /** Reads the list again after a write the server accepted, which shows the member's access is back. */
    reinstate: () => { if (outOfScope) setReinstated((count) => count + 1); },
    mutationSignal: () => busy ? undefined : lifetime.current?.signal,
    remember: (item: T) => {
      const listed = queryClient.getQueryData<PagedData<T>>(queryKey)?.pages
        .some((entry) => entry.items.some(({ id }) => id === item.id)) ?? false;
      // A new record of a numbered list is on the first page, so that page comes back on screen.
      if (numbered && !listed) setWanted({ key: keyHash, index: 0 });
      queryClient.setQueryData<PagedData<T>>(queryKey, (current) => {
        if (!current) return current;
        // A sorted list, or one paged by number, keeps a record it already shows in its place.
        const inPlace = (serverOrder || numbered) && current.pages.some((entry) => entry.items.some(({ id }) => id === item.id));
        return {
          ...current,
          pages: current.pages.map((entry, index) => ({
            ...entry,
            items: inPlace
              ? entry.items.map((existing) => (existing.id === item.id ? item : existing))
              : [...entry.items.filter(({ id }) => id !== item.id), ...(index === 0 ? [item] : [])],
          })),
        };
      });
    },
  } as const;
}

function appendUnique<T extends { id: string }>(existing: T[], incoming: T[]): T[] {
  const seen = new Set(existing.map(({ id }) => id));
  return [...existing, ...incoming.filter(({ id }) => !seen.has(id))];
}
