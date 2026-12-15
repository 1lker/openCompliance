import { HStack } from "@astryxdesign/core/HStack";
import { Pagination, type PaginationProps } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { PageFailure } from "../states/PageFailure";
import { Pager } from "../states/Pager";
import { ContentStack } from "./TextHelpers";

/**
 * Previous and Next for a cursor-paged list, with the page on screen named beside them ("Page 2"). A cursor list does
 * not know its page count, so Astryx's own page text has nothing to show; this keeps one look on every such list.
 */
export function CursorPagination(props: Omit<PaginationProps, "variant"> & { page: number }) {
  return (
    <HStack gap={3} align="center">
      <Text as="span" type="supporting" color="secondary" hasTabularNumbers>Page {props.page.toLocaleString("en-US")}</Text>
      <Pagination {...props} variant="none" />
    </HStack>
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
  /** Rows a full page holds; with `itemCount` the pager names the rows on screen, for example `26-50`. */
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
