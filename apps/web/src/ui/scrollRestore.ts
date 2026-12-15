/**
 * The one rule for restoring a scroll position, shared by page-level restoration
 * (`routes/scrollRestoration.ts`) and SplitView's panes (`layout/SplitView.tsx`).
 * A restore re-applies its target while the content still moves, and stops when the
 * position has settled, the user scrolls, the surface unmounts, or the bound below runs out.
 */

/** How long a restored position must stay put before the restore counts as settled. */
export const SCROLL_RESTORE_SETTLE_MS = 250;

/** The longest a restore keeps re-applying its target, for slow devices and long lists. */
export const SCROLL_RESTORE_TIMEOUT_MS = 4000;

/** How far a scroll position may be from its target and still count as reached. */
export const SCROLL_EPSILON_PX = 1;

/** Keys that scroll by themselves: pressing one hands the scroll position back to the user. */
export const USER_SCROLL_KEYS: ReadonlySet<string> = new Set([
  "ArrowUp",
  "ArrowDown",
  "PageUp",
  "PageDown",
  "Home",
  "End",
  " ",
]);

/** Moves an element's scroll position at once (no smooth scrolling), leaving it alone when it is already there. */
export function setElementScrollTop(element: HTMLElement | null, top: number): void {
  if (!element) return;
  if (Math.abs(element.scrollTop - top) <= 0.5) return;
  if (typeof element.scrollTo === "function") {
    element.scrollTo({ top, behavior: "instant" });
  } else {
    element.scrollTop = top;
  }
}
