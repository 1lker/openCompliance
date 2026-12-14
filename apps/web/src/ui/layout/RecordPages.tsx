import { Pagination } from "@astryxdesign/core/Pagination";
import { PageFailure } from "../states/PageFailure";
import { ContentStack } from "./TextHelpers";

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
  /** The address of a page, for a register that keeps its page in the URL: Previous and Next are then links. */
  getPageHref?: (page: number) => string;
  /**
   * The page the person asked for could not be read. Its failure and Retry sit where the pager is, the rows read last
   * stay above it, and Previous and Next stay in reach.
   */
  failure?: { title: string; onRetry: () => void; isRetrying?: boolean };
};

/**
 * Pages a cursor-paged record list by number (DESIGN.md 4.3, pagination.md): Previous and Next under the last row, one
 * page of rows at a time, inside a record or a drawer, or under a register that keeps its page in the URL. A list with a
 * single page draws no pager.
 */
export function RecordPages({ label, page, hasMore, isDisabled, onChange, getPageHref, failure }: RecordPagesProps) {
  const pager = page > 1 || hasMore ? (
    <Pagination variant="none" label={label} page={page} hasMore={hasMore} isDisabled={isDisabled} onChange={onChange}
      getPageHref={getPageHref} />
  ) : null;
  if (!failure) return pager;
  return (
    <ContentStack>
      <PageFailure kind="load" title={failure.title} onRetry={failure.onRetry} isRetrying={failure.isRetrying} />
      {pager}
    </ContentStack>
  );
}
