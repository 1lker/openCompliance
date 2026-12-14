import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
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

function lastPageOf({ pageSize, totalItems, totalPages }: PagerProps): number | undefined {
  if (totalItems !== undefined) return Math.max(1, Math.ceil(totalItems / pageSize));
  return totalPages;
}

function hasOnePage(props: PagerProps): boolean {
  if (props.page > 1 || props.hasMore) return false;
  const last = lastPageOf(props);
  return last === undefined || last <= 1;
}

/**
 * Pages through a register longer than one page (pagination.md): the range as muted text at the left of the content
 * line, previous and next as ghost icon buttons at the right, under the last row. Only a register with more than one
 * page draws it, so a short one keeps its count in the toolbar. Previous is disabled, not hidden, on the first page and
 * next on the last, so the buttons never move; each carries a tooltip with its accessible name. It follows the
 * register's own paging (links, cursor, totals) and decides nothing about which rows a page holds. Pass it through the
 * `RegisterTable` `pagination` slot.
 */
export function Pager(props: PagerProps) {
  const narrow = useIsNarrow();
  if (hasOnePage(props)) return null;
  const { page, hasMore, label, onChange, getPageHref, isDisabled } = props;
  const last = lastPageOf(props);
  const hasPrevious = page > 1;
  const hasNext = hasMore === true || (last !== undefined && page < last);
  const range = pagerRange(props);
  const step = (target: number, name: string, icon: "chevronLeft" | "chevronRight", enabled: boolean) => (
    <IconButton
      label={name}
      tooltip={name}
      icon={<Icon icon={icon} size="sm" />}
      variant="ghost"
      size={narrow ? "md" : "sm"}
      isDisabled={!enabled || isDisabled}
      href={enabled && !isDisabled && getPageHref ? getPageHref(target) : undefined}
      onClick={() => onChange(target)}
    />
  );
  return (
    <HStack gap={3} vAlign="center" justify={range ? "between" : "end"}>
      {range && <Text type="supporting" color="secondary" hasTabularNumbers role="status">{range}</Text>}
      <HStack as="nav" aria-label={label} gap={1} vAlign="center">
        {step(page - 1, "Previous page", "chevronLeft", hasPrevious)}
        {step(page + 1, "Next page", "chevronRight", hasNext)}
      </HStack>
    </HStack>
  );
}

export type RegisterPagerProps = {
  /** The nav landmark's name, for example `Controls pages`. */
  label: string;
  /** The current page, 1-based. */
  page: number;
  /** Rows a full page holds. */
  pageSize: number;
  /** The server's total for the active filters. A register without one (cursor paging) keeps `RecordPages`. */
  totalItems: number;
  /** Rows on this page. */
  itemCount: number;
  getPageHref: (page: number) => string;
  isDisabled?: boolean;
};

/**
 * PREVIEW (shadcn catalog item 02): the footer of a register whose server sends a total. The range of rows on this
 * page as muted text at the start (`31–60 of 92`), and at the end Astryx `Pagination variant="compact"` with
 * first and last: `«  ‹  Page 2 of 4  ›  »`, each a link to its page. One page draws nothing.
 */
export function RegisterPager({ label, page, pageSize, totalItems, itemCount, getPageHref, isDisabled }: RegisterPagerProps) {
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  if (totalPages <= 1 && page <= 1) return null;
  const range = pagerRange({ page, pageSize, totalItems, itemCount })?.replace("-", "–");
  return (
    <HStack gap={3} vAlign="center" justify="between">
      <Text type="supporting" color="secondary" hasTabularNumbers>{range}</Text>
      <Pagination
        label={label}
        variant="compact"
        hasFirstLast
        size="sm"
        page={page}
        totalPages={totalPages}
        isDisabled={isDisabled}
        onChange={() => undefined}
        getPageHref={getPageHref}
      />
    </HStack>
  );
}
