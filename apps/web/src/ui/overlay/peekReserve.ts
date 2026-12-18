import { useLayoutEffect, type RefObject } from "react";

/**
 * The least a list keeps beside a peek. With less room than this the peek lies over the page, as it always did; with
 * this much or more the page gives the peek its width (DESIGN.md 1.3).
 */
const MIN_PAGE_ROOM_PX = 400;
/** The page's own inset on both sides of its column (`Page`: `--spacing-6` each). */
const PAGE_INSET_PX = 48;
/** The page has reached its new width (`--duration-medium` in `page.css`, with a frame to spare). */
const SETTLED_AFTER_MS = 320;

/** The outermost page frame: the one the peek sits beside. */
function findPageFrame(): HTMLElement | null {
  return document.querySelector<HTMLElement>(".oc-page-layout:not(.oc-page-layout .oc-page-layout)");
}

/**
 * A list's tabs and its filters share one row while they fit. Beside a peek the row is shorter, and filters that leave
 * it part-way through the page's move would push the list down under the reader's eyes. So a row that will not hold
 * both at the page's new width gives its filters their own line at once, as the peek starts to open.
 */
function markRowsThatWillWrap(frame: HTMLElement, roomForColumn: number): HTMLElement[] {
  const marked: HTMLElement[] = [];
  for (const row of frame.querySelectorAll<HTMLElement>('.oc-view-tabs[data-has-tabs="true"]')) {
    const nav = row.querySelector<HTMLElement>(":scope > .oc-area-nav");
    const end = row.querySelector<HTMLElement>(":scope > .oc-view-tabs-end");
    if (!nav || !end) continue;
    const floor = Number.parseFloat(getComputedStyle(end).getPropertyValue("--oc-view-tabs-end-min")) || 0;
    const gap = Number.parseFloat(getComputedStyle(row).columnGap) || 0;
    const widthAfter = Math.min(row.clientWidth, roomForColumn);
    if (floor > 0 && nav.offsetWidth + gap + floor > widthAfter) {
      row.dataset.peekWrap = "true";
      marked.push(row);
    }
  }
  return marked;
}

/**
 * While a side peek is open beside a page (not covering it: from 1024 px, outside the Settings pane), the page gives
 * the peek its width: the page frame takes the peek's width as end padding, so nothing of the list, its filters or
 * the page's actions lies under the peek, and the list it was opened from stays whole beside it (DESIGN.md 1.3). A
 * column that still fits beside the peek keeps its width and only moves; a column that does not, narrows.
 * The peek tells the page through values on the root element: `data-oc-peek-open`, `--oc-peek-overlap` (the peek's
 * width) and, while the page keeps at least `MIN_PAGE_ROOM_PX` beside the peek, `data-oc-peek-push`. `page.css` turns
 * them into the page frame's end padding. A page with less room than that is not narrowed: its column moves as far as
 * it fits and the peek lies over the rest. Once the page has settled, the row the peek was opened from is brought
 * into view if the narrower page moved it out.
 */
export function usePeekReservesPage(isActive: boolean, dialogRef: RefObject<HTMLElement | null>): void {
  useLayoutEffect(() => {
    if (!isActive || typeof document === "undefined") return;
    const root = document.documentElement;
    let frame = 0;
    let settle = 0;
    let observer: ResizeObserver | undefined;
    let wrapped: HTMLElement[] = [];
    // offsetWidth ignores the slide-in transform, so the page moves once, to where the peek will end.
    const measure = (dialog: HTMLElement) => {
      const overlap = dialog.offsetWidth;
      root.style.setProperty("--oc-peek-overlap", `${overlap}px`);
      root.dataset.ocPeekOpen = "true";
      const page = findPageFrame();
      const room = page ? page.clientWidth - overlap - PAGE_INSET_PX : 0;
      if (page && room >= MIN_PAGE_ROOM_PX) {
        if (root.dataset.ocPeekPush !== "true") wrapped = markRowsThatWillWrap(page, room);
        root.dataset.ocPeekPush = "true";
      } else {
        delete root.dataset.ocPeekPush;
      }
    };
    const attach = () => {
      const dialog = dialogRef.current;
      if (!dialog) {
        frame = requestAnimationFrame(attach);
        return;
      }
      measure(dialog);
      observer = new ResizeObserver(() => measure(dialog));
      observer.observe(dialog);
      settle = window.setTimeout(() => {
        if (root.dataset.ocPeekPush !== "true") return;
        const row = findPageFrame()?.querySelector<HTMLElement>('[aria-current="true"]');
        row?.scrollIntoView({ block: "nearest", inline: "nearest" });
      }, SETTLED_AFTER_MS);
    };
    attach();
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(settle);
      observer?.disconnect();
      for (const row of wrapped) delete row.dataset.peekWrap;
      delete root.dataset.ocPeekOpen;
      delete root.dataset.ocPeekPush;
      root.style.removeProperty("--oc-peek-overlap");
    };
  }, [isActive, dialogRef]);
}
