import { useLayoutEffect, useSyncExternalStore, type RefObject } from "react";
import { flushSync } from "react-dom";

/**
 * The least a list keeps beside a peek. With less room than this the peek lies over the page, as it always did; with
 * this much or more the page gives the peek its width (DESIGN.md 1.3).
 */
const MIN_PAGE_ROOM_PX = 400;
/** The page's own inset on both sides of its column (`Page`: `--spacing-6` each). */
const PAGE_INSET_PX = 48;
/** How long the page takes to reach its new width (`--duration-medium` in `page.css`), with room to spare. */
const SETTLE_MS = 450;

/** The outermost page frame: the one the peek sits beside. */
function findPageFrame(): HTMLElement | null {
  return document.querySelector<HTMLElement>(".oc-page-layout:not(.oc-page-layout .oc-page-layout)");
}

/**
 * A list's tabs and its filters share one row while they fit. Beside a peek the row is shorter, and filters that leave
 * it part-way through the page's move would push the list down under the reader's eyes. So a row that will not hold
 * both at the page's new width gives its filters their own line at once, as the peek starts to open.
 */
function clearWrapMarks(frame: HTMLElement): void {
  for (const row of frame.querySelectorAll<HTMLElement>('.oc-view-tabs[data-peek-wrap="true"]')) {
    delete row.dataset.peekWrap;
  }
}

function markRowsThatWillWrap(frame: HTMLElement, roomForColumn: number): void {
  clearWrapMarks(frame);
  for (const row of frame.querySelectorAll<HTMLElement>('.oc-view-tabs[data-has-tabs="true"]')) {
    const nav = row.querySelector<HTMLElement>(":scope > .oc-area-nav");
    const end = row.querySelector<HTMLElement>(":scope > .oc-view-tabs-end");
    if (!nav || !end) continue;
    const floor = Number.parseFloat(getComputedStyle(end).getPropertyValue("--oc-view-tabs-end-min")) || 0;
    const gap = Number.parseFloat(getComputedStyle(row).columnGap) || 0;
    const widthAfter = Math.min(row.clientWidth, roomForColumn);
    if (floor > 0 && nav.offsetWidth + gap + floor > widthAfter) row.dataset.peekWrap = "true";
  }
}

// Keep the register columns and toolbar in the same layout throughout the width transition.
// The page's final inner width is known before the resize observer reports the first intermediate width.
function setColumnLimit(page: HTMLElement, width?: number) {
  if (width !== undefined && page.dataset.peekColumnLimit === String(width)) return;
  if (width === undefined) delete page.dataset.peekColumnLimit;
  else page.dataset.peekColumnLimit = String(width);
  page.dispatchEvent(new Event("oc:peek-columns", { bubbles: true }));
}

function subscribeLayout(listener: () => void) {
  window.addEventListener("oc:peek-columns", listener);
  return () => window.removeEventListener("oc:peek-columns", listener);
}

/** A separate toolbar should rejoin the tabs only once the page has widened. */
export function usePeekColumnReserved() {
  return useSyncExternalStore(subscribeLayout, () => Boolean(findPageFrame()?.dataset.peekColumnLimit), () => false);
}

function releaseLayout(page: HTMLElement) {
  const release = () => {
    if (document.documentElement.dataset.ocPeekPush) return;
    clearWrapMarks(page);
    setColumnLimit(page);
  };
  const resize = page.getAnimations().find(animation =>
    animation instanceof CSSTransition && animation.transitionProperty.startsWith("padding-"));
  if (!resize) {
    release();
    return;
  }
  // Release the toolbar and React's column header in the same paint, also on cancellation.
  const finish = () => flushSync(release);
  void resize.finished.then(finish, finish);
}

/** The page's own scroller (`routes/scrollRestoration.ts` names the same two). */
const PAGE_SCROLLER_SELECTOR = '[data-oc-page-scroller="true"], .astryx-layout-content';

/**
 * The nearest ancestor that can scroll the row up or down now. An ancestor that only scrolls sideways (a table's
 * wrapper computes `overflow-y: auto` too) has no range and is passed over; the page's own scroller is taken even
 * before it has a range, because the page may be about to grow.
 */
function findScroller(element: HTMLElement): HTMLElement | null {
  for (let parent = element.parentElement; parent; parent = parent.parentElement) {
    if (parent === document.body || parent === document.documentElement) break;
    const overflow = getComputedStyle(parent).overflowY;
    if (overflow !== "auto" && overflow !== "scroll") continue;
    if (parent.scrollHeight > parent.clientHeight + 1 || parent.matches(PAGE_SCROLLER_SELECTOR)) return parent;
  }
  return document.scrollingElement instanceof HTMLElement ? document.scrollingElement : null;
}

/**
 * Keeps one row where the reader's eye is while the page around it changes width. What stands above a list can grow
 * when the page narrows (filters take their own line, two charts stack) and shrink again when it widens; the page is
 * scrolled by exactly that much, frame by frame, so the row the peek belongs to does not move up or down. It stops at
 * once when the reader scrolls. Returns the function that stops it.
 */
function holdRowInPlace(row: HTMLElement, top: number): () => void {
  let frame = 0;
  let stopped = false;
  let observer: ResizeObserver | undefined;
  let isFirst = true;
  let lastResize = performance.now();
  const stop = () => {
    stopped = true;
    observer?.disconnect();
    cancelAnimationFrame(frame);
    window.removeEventListener("wheel", stop);
    window.removeEventListener("touchmove", stop);
    window.removeEventListener("keydown", stop);
    window.removeEventListener("pointerdown", stop);
  };
  const hold = () => {
    if (stopped) return;
    if (!row.isConnected) {
      stop();
      return;
    }
    const wasFirst = isFirst;
    isFirst = false;
    const scroller = findScroller(row);
    if (!scroller) {
      stop();
      return;
    }
    // At the first row, keep the list at its start. A taller toolbar can otherwise
    // consume the list's top inset and leave it partially scrolled after closing.
    const edge = scroller.getBoundingClientRect().top + scroller.clientTop;
    if (scroller.scrollTop === 0 && edge > top && row === scroller.querySelector("tbody tr")) return;
    // A wrapped toolbar can move the visible area below the row's original position.
    // Keep the entire leading edge in view, including the padding around the focused title.
    const targetTop = Math.max(top, edge);
    const moved = row.getBoundingClientRect().top - targetTop;
    if (Math.abs(moved) < 1) return;
    const before = scroller.scrollTop;
    scroller.scrollTop += moved;
    if (Math.abs(row.getBoundingClientRect().top - targetTop) <= 2) return;
    // The list cannot scroll that far. A change that landed at once (the filters' own line) is then shown whole, in
    // one step, not part of the way; later the row is left where the scroll got it. Either way the hold ends, so the
    // row does not go part of the way and back as the room to scroll comes and goes.
    if (wasFirst) scroller.scrollTop = before;
    stop();
  };
  const tick = () => {
    hold();
    if (stopped) return;
    if (performance.now() - lastResize < SETTLE_MS) frame = requestAnimationFrame(tick);
    else stop();
  };
  window.addEventListener("wheel", stop, { passive: true });
  window.addEventListener("touchmove", stop, { passive: true });
  window.addEventListener("keydown", stop);
  window.addEventListener("pointerdown", stop);
  // A register can change its column mode after the animation frame callback. Recheck
  // the row when the table actually resizes, before a displaced row reaches the screen.
  const table = row.closest("table");
  if (table && typeof ResizeObserver !== "undefined") {
    observer = new ResizeObserver(() => {
      lastResize = performance.now();
      hold();
    });
    observer.observe(table);
  }
  // Once now, before the next paint: a change that lands at once (a line of filters under the tabs) is never seen.
  hold();
  if (!stopped) frame = requestAnimationFrame(tick);
  return stop;
}

/**
 * `data-oc-peek-fold` on the root tells a filter bar that its page is narrow only because of a peek, so it keeps
 * folding into "Filters" on one line. It outlives the peek by the time the page takes to widen again: a bar that laid
 * all its controls out for those frames would push the list down and pull it back.
 */
let unfoldTimer = 0;

function setFold(root: HTMLElement, isFolded: boolean): void {
  window.clearTimeout(unfoldTimer);
  if (isFolded) root.dataset.ocPeekFold = "true";
  else {
    unfoldTimer = window.setTimeout(() => {
      delete root.dataset.ocPeekFold;
      window.dispatchEvent(new Event("oc:peek-fold-end"));
    }, SETTLE_MS);
  }
}

/** The row a peek was opened from, as `PeekPanel` finds it to give focus back; other `aria-current` marks are not rows. */
function findOpenedRow(): HTMLElement | null {
  const current = findPageFrame()?.querySelector<HTMLElement>(
    '.oc-register-table [aria-current="true"]:not(.oc-row-trigger)',
  );
  return current?.closest("tr") ?? current ?? null;
}

/**
 * While a side peek is open beside a page (not covering it: from 1024 px, outside the Settings pane), the page gives
 * the peek its width: the page frame takes the peek's width as end padding, so nothing of the list, its filters or
 * the page's actions lies under the peek, and the list it was opened from stays whole beside it (DESIGN.md 1.3). A
 * column that still fits beside the peek keeps its width and only moves; a column that does not, narrows.
 * The peek tells the page through values on the root element: `data-oc-peek-open`, `--oc-peek-overlap` (the peek's
 * width) and, while the page keeps at least `MIN_PAGE_ROOM_PX` beside the peek, `data-oc-peek-push`. `page.css` turns
 * them into the page frame's end padding. A page with less room than that is not narrowed: its column moves as far as
 * it fits and the peek lies over the rest. The decision follows the window: it is taken again whenever the peek or
 * the page frame changes size. While the page narrows or widens, the row the peek was opened from is held where it
 * is (`holdRowInPlace`).
 */
export function usePeekReservesPage(isActive: boolean, dialogRef: RefObject<HTMLElement | null>): void {
  useLayoutEffect(() => {
    if (!isActive || typeof document === "undefined") return;
    const root = document.documentElement;
    let frame = 0;
    let observer: ResizeObserver | undefined;
    let stopHolding = () => {};
    let lastRow: HTMLElement | null = null;
    // offsetWidth ignores the slide-in transform, so the page moves once, to where the peek will end.
    const measure = (dialog: HTMLElement) => {
      const overlap = dialog.offsetWidth;
      const page = findPageFrame();
      const room = page ? page.clientWidth - overlap - PAGE_INSET_PX : 0;
      const push = page !== null && room >= MIN_PAGE_ROOM_PX;
      const changes = root.dataset.ocPeekOpen !== "true" || (root.dataset.ocPeekPush === "true") !== push;
      const row = changes ? findOpenedRow() : null;
      const top = row?.getBoundingClientRect().top;
      root.style.setProperty("--oc-peek-overlap", `${overlap}px`);
      root.dataset.ocPeekOpen = "true";
      if (page && push) {
        markRowsThatWillWrap(page, room);
        root.dataset.ocPeekPush = "true";
        setFold(root, true);
        setColumnLimit(page, room);
      } else {
        if (root.dataset.ocPeekPush === "true") setFold(root, false);
        delete root.dataset.ocPeekPush;
        if (page?.dataset.peekColumnLimit) releaseLayout(page);
      }
      if (row && top !== undefined) {
        lastRow = row;
        stopHolding();
        stopHolding = holdRowInPlace(row, top);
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
      // The frame's border box does not change with its end padding (its content box does), so watching that box
      // starts no loop.
      const page = findPageFrame();
      if (page) observer.observe(page, { box: "border-box" });
    };
    attach();
    return () => {
      cancelAnimationFrame(frame);
      observer?.disconnect();
      stopHolding();
      // Any row of the list tells how far the list moves; the opened one may already have lost its mark.
      const row = findOpenedRow() ?? (lastRow?.isConnected ? lastRow : null);
      const top = row?.getBoundingClientRect().top;
      const page = findPageFrame();
      if (root.dataset.ocPeekPush === "true") setFold(root, false);
      delete root.dataset.ocPeekOpen;
      delete root.dataset.ocPeekPush;
      root.style.removeProperty("--oc-peek-overlap");
      if (page?.dataset.peekColumnLimit) releaseLayout(page);
      if (row && top !== undefined) holdRowInPlace(row, top);
    };
  }, [isActive, dialogRef]);
}
