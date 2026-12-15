import type { InfiniteData } from "@tanstack/react-query";
import { useCallback, useState } from "react";

type InfiniteList<P> = {
  data?: InfiniteData<P, unknown>;
  hasNextPage: boolean;
  isFetching: boolean;
  isFetchNextPageError: boolean;
  fetchNextPage: () => Promise<unknown>;
};

/**
 * Shows an infinite query one page at a time, for `RecordPages` (DESIGN.md 4.3): a record section that reads its list
 * with `useInfiniteQuery` pages by number instead of growing under a Load more button. Pages read once are shown again
 * without a read; Next past the last page read reads it, and while it loads, or after it fails, the page read last stays
 * on screen. A refetch after a write keeps the page on screen.
 */
export function useInfinitePageNumber<P>(query: InfiniteList<P>) {
  const [wanted, setWanted] = useState(0);
  const loaded = query.data?.pages.length ?? 0;
  const shownIndex = Math.max(0, Math.min(wanted, loaded - 1));
  const { fetchNextPage, hasNextPage, isFetching } = query;

  const goTo = useCallback((target: number) => {
    const index = target - 1;
    if (isFetching || index < 0 || index === shownIndex) return;
    if (index < loaded) {
      setWanted(index);
    } else if (index === loaded && index === shownIndex + 1 && hasNextPage) {
      setWanted(index);
      void fetchNextPage();
    }
  }, [fetchNextPage, hasNextPage, isFetching, loaded, shownIndex]);

  return {
    /** The page on screen; while another page loads or after it failed, the page read last. */
    shown: query.data?.pages[shownIndex],
    /** The number of the page on screen, 1-based. */
    page: shownIndex + 1,
    /** A page follows the one on screen, read already or still to read. */
    hasMore: shownIndex < loaded - 1 || hasNextPage,
    /** The page asked for could not be read; the page read last is still on screen. */
    pageFailed: query.isFetchNextPageError && wanted >= loaded,
    goTo,
    /** Reads the page that failed again. */
    retry: () => {
      if (!isFetching) void fetchNextPage();
    },
  };
}
