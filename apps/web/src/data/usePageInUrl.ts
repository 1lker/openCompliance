import { useEffect, useRef } from "react";

/**
 * The page a numbered, cursor-paged list shows when the URL keeps its page, and the reads that bring it there. The pages
 * before the asked one are read first, one cursor after another, so a reload or Back shows the same page. Until the
 * asked page is read, the page shown before stays (`index`), or the list is `reaching` when none was shown. A list that
 * now holds fewer pages moves the URL to its last page. A page past the first that a change left with no rows is never
 * shown: the nearest page before it that holds rows stays on screen, also while the list is read again, and the URL
 * moves back to that page.
 */
export function usePageInUrl({ key, page, loaded, hasMore, failed, busy, isEmpty, readNext, onPageChange }: {
  /** The list's query key, hashed: a new key forgets the page shown before. */
  key: string;
  /** The page the URL names, 1-based; undefined when the list does not keep its page in the URL. */
  page: number | undefined;
  /** The pages read so far; 0 before the first is in. */
  loaded: number;
  /** Another page follows the last one read. */
  hasMore: boolean;
  /** Reading the page after the last one failed. */
  failed: boolean;
  busy: boolean;
  /** Whether the page read at this 0-based index holds no rows. */
  isEmpty: (index: number) => boolean;
  readNext: () => void;
  onPageChange?: (page: number) => void;
}) {
  const inUrl = page !== undefined;
  const wanted = Math.max(0, (page ?? 1) - 1);
  const settled = useRef<{ key: string; index: number } | null>(null);
  let index = Math.max(0, Math.min(wanted, loaded - 1));
  let reaching = false;
  if (inUrl && loaded > 0 && wanted >= loaded && hasMore && !failed) {
    const before = settled.current?.key === key ? settled.current.index : null;
    if (before !== null && before < loaded) index = before;
    else reaching = true;
  }
  let emptied = false;
  if (inUrl && loaded > 0 && !reaching && index === wanted) {
    while (index > 0 && isEmpty(index)) {
      index -= 1;
      emptied = true;
    }
  }
  if (inUrl && loaded > 0 && !reaching) settled.current = { key, index };

  useEffect(() => {
    if (!inUrl || loaded === 0 || busy || failed) return;
    if (wanted >= loaded) {
      if (hasMore) readNext();
      else onPageChange?.(loaded);
    } else if (emptied) {
      onPageChange?.(index + 1);
    }
  }, [busy, emptied, failed, hasMore, inUrl, index, loaded, onPageChange, readNext, wanted]);

  return {
    /** The 0-based index of the page on screen. */
    index,
    /** The asked page is still being read and no page was shown before it: the list is loading. */
    reaching,
    /** The page asked for could not be read; the page read last is on screen. */
    pageFailed: failed && wanted >= loaded,
  };
}
