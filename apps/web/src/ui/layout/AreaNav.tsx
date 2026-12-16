import type { MouseEvent, ReactNode } from "react";
import { isPlainLinkClick } from "../plainLinkClick";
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
  /** Draws a bottom hairline divider when rendered outside `LayoutHeader`'s own divider. */
  hasDivider?: boolean;
  /**
   * Takes a plain click on a tab in place of routing to its URL, so a view that switches its own data keeps itself and
   * the focused tab mounted. Modified clicks still open the URL.
   */
  onSelect?: (id: string) => void;
};

/**
 * Shared horizontal area navigation strip for sibling views (`Privacy`, `Connectors`, `Evidence`,
 * and non-ISO framework packs).
 *
 * Uses plain `<a>` links inside `<nav>` with `aria-current="page"` so every sibling link stays
 * directly reachable with `Tab`, scrolls sideways inside its own row on narrow viewports instead of
 * wrapping, and inherits SPA routing from `<NavigationRoot>`. Each link carries `data-tab-value` so `Page`
 * scrolls the current one into view the way it does for record tabs.
 */
export function AreaNav({
  label,
  items,
  currentId,
  hasDivider = false,
  onSelect,
}: AreaNavProps) {
  if (items.length <= 1) return null;

  return (
    <nav
      aria-label={label}
      className={hasDivider ? "oc-area-nav oc-area-nav-divider" : "oc-area-nav"}
    >
      <ul className="oc-area-nav-list">
        {items.map((item) => {
          const isCurrent = item.id === currentId;
          return (
            <li key={item.id} className="oc-area-nav-item">
              <a
                href={item.href}
                className="oc-area-nav-link"
                data-tab-value={item.id}
                aria-current={isCurrent ? "page" : undefined}
                onClick={onSelect ? (event: MouseEvent<HTMLAnchorElement>) => {
                  if (!isPlainLinkClick(event)) return;
                  event.preventDefault();
                  onSelect(item.id);
                } : undefined}
              >
                {item.label}
                {item.endContent !== undefined && item.endContent !== null && <>{" "}{item.endContent}</>}
              </a>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
