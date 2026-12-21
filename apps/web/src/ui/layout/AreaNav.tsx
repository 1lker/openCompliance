import { useLayoutEffect, useRef, type MouseEvent, type ReactNode } from "react";
import { formatFigure } from "../format";
import { isPlainLinkClick } from "../plainLinkClick";
import { usePhoneTabs } from "./PhoneTabs";
import "./inner-nav.css";
import "./record-page.css";

export type AreaNavItem = {
  id: string;
  label: string;
  href: string;
  /** After the label, as on a record tab: a small secondary count such as a section's open items. */
  endContent?: ReactNode;
};

export type AreaNavProps = {
  /** Accessible name for the `<nav>` landmark (e.g. `"Privacy sections"`). */
  label: string;
  items: readonly AreaNavItem[];
  currentId: string;
  /**
   * Takes a plain click on a tab in place of routing to its URL, so a view that switches its own data keeps itself and
   * the focused tab mounted. Modified clicks still open the URL.
   */
  onSelect?: (id: string) => void;
};

/**
 * The tab a member last activated, by its address. A tab that opens another screen of the same page takes the row down
 * with it, and the browser then drops focus to the document: the row that mounts with that tab current takes focus
 * back, so the keyboard stays on the tabs. Only for a short moment after the click, and only while nothing else has
 * taken focus.
 */
let activatedTab: { href: string; at: number } | undefined;
const ACTIVATED_TAB_WINDOW_MS = 4000;

/**
 * Shared horizontal area navigation strip for sibling views (`Privacy`, `Connectors`, `Evidence`,
 * and non-ISO framework packs).
 *
 * Uses plain `<a>` links inside `<nav>` with `aria-current="page"` so every sibling link stays
 * directly reachable with `Tab`, folds overflow into a menu on phones instead of
 * wrapping, and inherits SPA routing from `<NavigationRoot>`. Each link carries `data-tab-value` so `Page`
 * scrolls the current one into view the way it does for record tabs.
 */
export function AreaNav({
  label,
  items,
  currentId,
  onSelect,
}: AreaNavProps) {
  const navRef = useRef<HTMLElement>(null);
  const { menu, isFolded } = usePhoneTabs(navRef, items, currentId, onSelect);
  const hasTabs = items.length > 1;
  // The tabs by id: a new set of tabs mounts new items for the observer below to watch.
  const tabIds = items.map((item) => item.id).join("\n");

  // Marks the side(s) the row can still scroll to (`data-overflow`), where `inner-nav.css` fades the row out. A tab's
  // own text can change its width without changing the row's box (a count that loads after the row, a web font), so
  // the observer watches every tab as well as the row.
  useLayoutEffect(() => {
    const nav = navRef.current;
    const list = nav?.querySelector<HTMLElement>(":scope > .oc-area-nav-list");
    if (!nav || !list) return undefined;
    const mark = () => {
      const maxScroll = list.scrollWidth - list.clientWidth;
      const scrolled = Math.abs(list.scrollLeft);
      const start = maxScroll > 1 && scrolled > 1;
      const end = maxScroll > 1 && scrolled < maxScroll - 1;
      const overflow = start && end ? "both" : start ? "start" : end ? "end" : null;
      if (overflow) nav.setAttribute("data-overflow", overflow);
      else nav.removeAttribute("data-overflow");
    };
    mark();
    list.addEventListener("scroll", mark, { passive: true });
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(mark);
    observer?.observe(list);
    for (const tab of list.children) observer?.observe(tab);
    return () => {
      list.removeEventListener("scroll", mark);
      observer?.disconnect();
    };
  }, [hasTabs, tabIds]);

  const currentHref = items.find((item) => item.id === currentId)?.href;
  useLayoutEffect(() => {
    const activated = activatedTab;
    if (!activated || activated.href !== currentHref) return;
    activatedTab = undefined;
    if (performance.now() - activated.at > ACTIVATED_TAB_WINDOW_MS) return;
    const focused = document.activeElement;
    if (focused && focused !== document.body) return;
    navRef.current?.querySelector<HTMLElement>('[aria-current="page"]')?.focus({ preventScroll: true });
  }, [currentHref]);

  if (!hasTabs) return null;

  return (
    <nav
      ref={navRef}
      aria-label={label}
      className="oc-area-nav"
    >
      <ul className="oc-area-nav-list">
        {items.map((item) => {
          const isCurrent = item.id === currentId;
          return (
            <li key={item.id} className={isFolded(item.id) ? "oc-area-nav-item oc-folded-tab" : "oc-area-nav-item"}>
              <a
                href={item.href}
                className="oc-area-nav-link"
                data-tab-value={item.id}
                aria-current={isCurrent ? "page" : undefined}
                onClick={(event: MouseEvent<HTMLAnchorElement>) => {
                  if (!isPlainLinkClick(event)) return;
                  activatedTab = { href: item.href, at: performance.now() };
                  if (!onSelect) return;
                  event.preventDefault();
                  onSelect(item.id);
                }}
              >
                <span className="oc-area-nav-label" data-label={item.label}><span>{item.label}</span></span>
                {item.endContent !== undefined && item.endContent !== null && <>{" "}{formatFigure(item.endContent)}</>}
              </a>
            </li>
          );
        })}
      </ul>
      {menu}
    </nav>
  );
}
