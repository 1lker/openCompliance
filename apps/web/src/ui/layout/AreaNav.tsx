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

const ACTIVATED_TAB_WINDOW_MS = 4000;
type TabActivation = {
  area: string;
  href: string;
  sibling?: { target: "more"; location: string } | { target: "link"; href: string; location: string };
  cancel: () => void;
};
let activatedTab: TabActivation | undefined;

// A loading shell and the loaded view can each mount the same link. Keep its focus through both,
// but stop immediately when the member moves on, even if the next control also gets unmounted.
function rememberActivation(area: string, href: string) {
  activatedTab?.cancel();
  const controller = new AbortController();
  const options = { capture: true, signal: controller.signal };
  const cancel = () => {
    window.clearTimeout(timer);
    controller.abort();
    activatedTab = undefined;
  };
  const timer = window.setTimeout(cancel, ACTIVATED_TAB_WINDOW_MS);
  const activation: TabActivation = { area, href, cancel };
  activatedTab = activation;
  let returningFromMenu = true;
  // Tabbing into browser chrome sends no focusin event to the next control.
  window.addEventListener("blur", cancel, { signal: controller.signal });
  window.addEventListener("pointerdown", cancel, options);
  window.addEventListener("keydown", (event) => {
    returningFromMenu = false;
    if (event.key !== "Tab" && event.key !== "Shift") cancel();
  }, options);
  window.addEventListener("focusin", (event) => {
    const target = event.target;
    // Closing the overflow menu gives its trigger focus before the selected screen mounts.
    if (returningFromMenu && target instanceof Element && target.closest(".oc-area-nav .oc-tabs-more")) return;
    returningFromMenu = false;
    const nav = target instanceof Element ? target.closest(".oc-area-nav") : null;
    if (!nav || nav.getAttribute("aria-label") !== area
        || nav.querySelector('[aria-current="page"]')?.getAttribute("href") !== href) return cancel();
    if (target instanceof HTMLButtonElement && target.closest(".oc-tabs-more")) {
      activation.sibling = { target: "more", location: window.location.href };
      return;
    }
    const link = target instanceof HTMLAnchorElement ? target.getAttribute("href") : null;
    if (!link) return cancel();
    // Tab can move within the strip while the request is pending. Follow that choice only on this URL.
    activation.sibling = link === href ? undefined : { target: "link", href: link, location: window.location.href };
  }, options);
}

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
  const { menu, isFolded } = usePhoneTabs(navRef, items, currentId, onSelect, href => rememberActivation(label, href));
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

  const hasMenu = Boolean(menu);
  const currentHref = items.find((item) => item.id === currentId)?.href;
  useLayoutEffect(() => {
    const activated = activatedTab;
    if (!activated || activated.area !== label || activated.href !== currentHref) return;
    if (activated.sibling && activated.sibling.location !== window.location.href) return activated.cancel();
    const focused = document.activeElement;
    if (focused && focused !== document.body && !focused.closest(".oc-area-nav .oc-tabs-more")) return;
    // PhoneTabs measures the links before it mounts the overflow trigger.
    if (activated.sibling?.target === "more") {
      navRef.current?.querySelector<HTMLButtonElement>(".oc-tabs-more button")?.focus({ preventScroll: true });
      return;
    }
    const href = activated.sibling?.href ?? activated.href;
    const links = navRef.current?.querySelectorAll<HTMLAnchorElement>(".oc-area-nav-link");
    Array.from(links ?? []).find(link => link.getAttribute("href") === href)?.focus({ preventScroll: true });
  }, [currentHref, label, hasMenu]);

  if (!hasTabs) return null;

  return (
    <nav
      ref={navRef}
      aria-label={label}
      className="oc-area-nav"
      data-folded={hasMenu || undefined}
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
                  rememberActivation(label, item.href);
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
