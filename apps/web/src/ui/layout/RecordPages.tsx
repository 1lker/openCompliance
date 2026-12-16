import { PageFailure } from "../states/PageFailure";
import { Pager } from "../states/Pager";
import { ContentStack } from "./TextHelpers";

export type CursorPaginationProps = {
  /** The pager's landmark name, for example `Activity pages`. */
  label: string;
  /** The page on screen, 1-based. */
  page: number;
  /** Another page follows this one. */
  hasMore?: boolean;
  /** The number of pages, when the list knows it. */
  totalPages?: number;
  /** Stops Previous and Next while a page loads; the pager stays where it is. */
  isDisabled?: boolean;
  /** Called with the page to show, for a list that keeps its own trail. Left out when `getPageHref` links each page. */
  onChange?: (page: number) => void;
  /** The address of a page: the steps are links, so a page opens in a new tab and Back returns to it. */
  getPageHref?: (page: number) => string;
};

/**
 * Previous and Next for a cursor-paged list, with the page on screen named at the start ("Page 2"): the shared `Pager`
 * (tables spec), so a cursor list pages with the same bordered steps as every other register. A list that links its
 * pages (`getPageHref`) navigates by the link; `onChange` then only runs where no link is given.
 */
export function CursorPagination({ label, page, hasMore, totalPages, isDisabled, onChange, getPageHref }: CursorPaginationProps) {
  return (
    <Pager
      label={label}
      page={page}
      hasMore={hasMore}
      totalPages={totalPages}
      isDisabled={isDisabled}
      onChange={getPageHref ? undefined : onChange}
      getPageHref={getPageHref}
      pageSize={1}
      itemCount={0}
    />
  );
}

export type RecordPagesProps = {
  /** The pager's landmark name, for example `Evidence item pages`. */
  label: string;
  /** The page on screen, 1-based. */
  page: number;
  /** Another page follows this one. */
  hasMore: boolean;
  /** Stops Previous and Next while a page loads or the list cannot move; the pager stays where it is. */
  isDisabled?: boolean;
  onChange: (page: number) => void;
  /** Rows a full page holds; with `itemCount` the pager names the rows on screen, for example `26–50`. */
  pageSize?: number;
  /** Rows on this page. Left out, the pager draws Previous and Next alone. */
  itemCount?: number;
  /**
   * The page the person asked for could not be read. Its failure and Retry sit where the pager is, the rows read last
   * stay above it, and Previous and Next stay in reach.
   */
  failure?: { title: string; onRetry: () => void; isRetrying?: boolean };
};

/**
 * Pages a cursor-paged record list with the shared `Pager` (DESIGN.md 4.3, pagination.md): the rows on screen and
 * Previous and Next under the last row, one page of rows at a time, inside a record or a drawer, or under a register
 * that keeps its page in the URL. A list with a single page draws no pager.
 */
export function RecordPages({ label, page, hasMore, isDisabled, onChange, pageSize, itemCount, failure }: RecordPagesProps) {
  const counted = pageSize !== undefined && itemCount !== undefined;
  const pager = (
    <Pager
      label={label}
      page={page}
      hasMore={hasMore}
      isDisabled={isDisabled}
      onChange={onChange}
      pageSize={counted ? pageSize : 1}
      itemCount={counted ? itemCount : 0}
    />
  );
  if (!failure) return pager;
  return (
    <ContentStack>
      <PageFailure kind="load" title={failure.title} onRetry={failure.onRetry} isRetrying={failure.isRetrying} />
      {pager}
    </ContentStack>
  );
}
