import { i18n } from "../../i18n";
import { formatCount } from "../format";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useRef, type MouseEvent } from "react";
import { isPlainLinkClick } from "../plainLinkClick";

const t = i18n.getFixedT(null, "shell-home");

type PagerBase = {
  /** The current page, 1-based. */
  page: number;
  /** Rows a full page holds. The range is counted from it. */
  pageSize: number;
  /** The nav landmark's name, for example `Tests pages`. */
  label: string;
  /**
   * Called when the page changes. A register that links each page passes `getPageHref` and leaves this out: the link
   * navigates. A register that passes both (cursor paging that keeps its own trail) gets a plain click here instead
   * of the link, so a click navigates once; a click that opens a new tab still follows the link.
   */
  onChange?: (page: number) => void;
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
    /** The total, when the server sends one: the range then reads `1–25 of 143`. */
    totalItems: number;
    /** Rows on this page; defaults to a full page up to the total. */
    itemCount?: number;
  }
  | {
    totalItems?: undefined;
    /** Rows on this page. With no total the range reads `26–50`; a total is never guessed. */
    itemCount: number;
  }
);

/** The range of rows this page holds, `1–25 of 143` with a total and `26–50` without one (an en dash, as a range is set). */
export function pagerRange({ page, pageSize, totalItems, itemCount }: Pick<PagerProps, "page" | "pageSize" | "totalItems" | "itemCount">): string | null {
  const rows = itemCount ?? (totalItems === undefined ? 0 : Math.min(pageSize, totalItems - (page - 1) * pageSize));
  if (rows <= 0) return null;
  const from = (page - 1) * pageSize + 1;
  const to = from + rows - 1;
  const span = from === to ? formatCount(from) : t("states.interval", { from: formatCount(from), to: formatCount(to) });
  return totalItems === undefined ? span : t("states.range", { span, total: formatCount(totalItems) });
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
 * Pages through a register longer than one page (DESIGN.md 4.3, tables spec): the range as muted text at the left of the
 * content line, previous and next as a pair of outlined icon buttons at the right (`.oc-pager-steps`: a ghost button
 * with a hairline edge), under the last row, as shadcn's data table and Stripe's lists page. Only a register with more than one
 * page draws it, so a short one keeps its count in the toolbar. Previous is disabled, not hidden, on the first page and
 * next on the last, so the buttons never move; each is a 32 px square, as tall as the toolbar's controls, and carries a
 * tooltip with its accessible name. It follows the register's own paging (links, cursor, totals) and decides nothing
 * about which rows a page holds. Pass it through the `RegisterTable` `pagination` slot.
 */
export function Pager(props: PagerProps) {
  if (hasOnePage(props)) return null;
  const { page, hasMore, label, onChange, getPageHref, isDisabled } = props;
  const last = lastPageOf(props);
  const hasPrevious = page > 1;
  const hasNext = hasMore === true || (last !== undefined && page < last);
  // A list that does not count its rows names the page instead ("Page 2", or "Page 2 of 6" when the pages are known).
  const range = pagerRange(props)
    ?? (last === undefined ? t("states.page", { page: formatCount(page) }) : t("states.pages", { page: formatCount(page), last: formatCount(last) }));
  const step = (target: number, name: string, icon: "chevronLeft" | "chevronRight", enabled: boolean) => (
    <PagerStep
      name={name}
      icon={icon}
      isDisabled={!enabled || isDisabled === true}
      href={enabled && !isDisabled && getPageHref ? getPageHref(target) : undefined}
      onPage={onChange ? () => onChange(target) : undefined}
    />
  );
  return (
    <HStack gap={3} vAlign="center" justify={range ? "between" : "end"}>
      {range && <Text type="supporting" color="secondary" hasTabularNumbers role="status">{range}</Text>}
      <HStack as="nav" aria-label={label} gap={2} vAlign="center" className="oc-pager-steps">
        {step(page - 1, t("states.previousPage"), "chevronLeft", hasPrevious)}
        {step(page + 1, t("states.nextPage"), "chevronRight", hasNext)}
      </HStack>
    </HStack>
  );
}

/**
 * A step swaps between a link and a disabled button while a page loads or at either end, and React replaces the
 * element. The ref cleanup runs before the old node leaves, so a step that held focus hands it to its replacement when
 * focus fell to the page; focus moved elsewhere is never pulled back.
 */
function useFocusAcrossSwap() {
  const focused = useRef<HTMLElement | null>(null);
  return useCallback((node: HTMLButtonElement | null) => {
    if (node === null) return undefined;
    const outgoing = focused.current;
    focused.current = null;
    const fell = document.activeElement === null || document.activeElement === document.body;
    if (outgoing !== null && outgoing !== node && !outgoing.isConnected && fell) node.focus();
    return () => {
      focused.current = document.activeElement === node ? node : null;
    };
  }, []);
}

type PagerStepProps = {
  name: string;
  icon: "chevronLeft" | "chevronRight";
  isDisabled: boolean;
  href: string | undefined;
  onPage: (() => void) | undefined;
};

function PagerStep({ name, icon, isDisabled, href, onPage }: PagerStepProps) {
  const ref = useFocusAcrossSwap();
  return (
    <IconButton
      ref={ref}
      label={name}
      tooltip={name}
      icon={<Icon icon={icon} size="sm" />}
      variant="ghost"
      // The app's one control size (DESIGN.md §4.8): 32 px square at a fine pointer, the touch target below 640 px and on touch.
      size="md"
      isDisabled={isDisabled}
      href={href}
      onClick={onPage ? (event: MouseEvent) => {
        if (href !== undefined) {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
        }
        onPage();
      } : undefined}
    />
  );
}
