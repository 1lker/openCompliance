import { HStack } from "@astryxdesign/core/HStack";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { useIsNarrow } from "../breakpoints";

type PagerBase = {
  /** The current page, 1-based. */
  page: number;
  /** Rows a full page holds. The range is counted from it. */
  pageSize: number;
  /** The nav landmark's name, for example `Tests pages`. */
  label: string;
  /** Called when the page changes. A register that links each page leaves it empty and passes `getPageHref`. */
  onChange: (page: number) => void;
  /** The address of a page, so each one opens in a new tab and Back returns to it. */
  getPageHref?: (page: number) => string;
  /** More pages follow this one (cursor paging, where the total is not known). */
  hasMore?: boolean;
  /** The number of pages, when the server says. */
  totalPages?: number;
  /** Stops both controls while another page loads; the pager stays where it is. */
  isDisabled?: boolean;
};

export type PagerProps = PagerBase & (
  | {
    /** The total, when the server sends one: the range then reads `1-25 of 143`. */
    totalItems: number;
    /** Rows on this page; defaults to a full page up to the total. */
    itemCount?: number;
  }
  | {
    totalItems?: undefined;
    /** Rows on this page. With no total the range reads `26-50`; a total is never guessed. */
    itemCount: number;
  }
);

/** The range of rows this page holds, `1-25 of 143` with a total and `26-50` without one. */
export function pagerRange({ page, pageSize, totalItems, itemCount }: Pick<PagerProps, "page" | "pageSize" | "totalItems" | "itemCount">): string | null {
  const rows = itemCount ?? (totalItems === undefined ? 0 : Math.min(pageSize, totalItems - (page - 1) * pageSize));
  if (rows <= 0) return null;
  const from = (page - 1) * pageSize + 1;
  const to = from + rows - 1;
  const span = from === to ? `${from}` : `${from}-${to}`;
  return totalItems === undefined ? span : `${span} of ${totalItems}`;
}

function hasOnePage({ page, pageSize, totalItems, totalPages, hasMore }: PagerProps): boolean {
  if (page > 1 || hasMore) return false;
  if (totalPages !== undefined) return totalPages <= 1;
  return totalItems === undefined || totalItems <= pageSize;
}

/**
 * Pages through a register longer than one page (pagination.md): the range as muted text at the left of the content
 * line, previous and next as ghost icon buttons at the right, under the last row. Only a register with more than one
 * page draws it, so a short one keeps its count in the toolbar. Previous is disabled, not hidden, on the first page and
 * next on the last, so the buttons never move. It forwards the register's own paging (links, cursor, totals) to the
 * Astryx `Pagination`; it adds the range and decides nothing about which rows a page holds. Pass it through the
 * `RegisterTable` `pagination` slot.
 */
export function Pager(props: PagerProps) {
  const narrow = useIsNarrow();
  if (hasOnePage(props)) return null;
  const { page, pageSize, totalItems, totalPages, hasMore, label, onChange, getPageHref, isDisabled } = props;
  const range = pagerRange(props);
  return (
    <HStack gap={3} vAlign="center" justify={range ? "between" : "end"}>
      {range && <Text type="supporting" color="secondary" hasTabularNumbers role="status">{range}</Text>}
      <Pagination
        variant="none"
        size={narrow ? "md" : "sm"}
        label={label}
        page={page}
        pageSize={pageSize}
        totalItems={totalItems}
        totalPages={totalPages}
        hasMore={hasMore}
        onChange={onChange}
        getPageHref={getPageHref}
        isDisabled={isDisabled}
      />
    </HStack>
  );
}
