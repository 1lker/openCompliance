import { useMediaQuery } from "@astryxdesign/core/hooks";
import { useSyncExternalStore } from "react";

/**
 * DESIGN.md 4.8 and LAYOUT-SPEC §6: the two breakpoints Astryx itself uses.
 * - Below 640 px (`40rem`): stacked register rows, full-width drawers/peeks, stacked header actions,
 *   and auto-height scrolling pages (also applied when viewport height drops below `40rem`).
 * - Below 1024 px (`64rem`): side rail collapses to mobile drawer, split view stacks.
 */
export const NARROW_BREAKPOINT_PX = 640;
export const COMPACT_BREAKPOINT_PX = 1024;
const NARROW_BREAKPOINT_REM = 40;

export const NARROW_MEDIA_QUERY = `(width < ${NARROW_BREAKPOINT_REM}rem)`;
export const SHORT_MEDIA_QUERY = `(height < ${NARROW_BREAKPOINT_REM}rem)`;
export const COMPACT_MEDIA_QUERY = "(width < 64rem)";
/** A wide screen with a fine pointer: a register's row checkboxes hang in the gutter and show on hover (RegisterTable). */
export const GUTTER_SELECTION_QUERY = "(width >= 64rem) and (hover: hover) and (pointer: fine)";

export { useMediaQuery };

const shortRootRemListeners = new Set<() => void>();
let stopShortRootRemWatch: (() => void) | null = null;

function notifyShortRootRemListeners(): void {
  for (const listener of Array.from(shortRootRemListeners)) {
    listener();
  }
}

function subscribeShortRootRem(listener: () => void): () => void {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return () => {};
  }
  shortRootRemListeners.add(listener);
  if (stopShortRootRemWatch === null) {
    window.addEventListener("resize", notifyShortRootRemListeners);
    const mutationObserver = typeof MutationObserver !== "undefined"
      ? new MutationObserver(notifyShortRootRemListeners)
      : null;
    mutationObserver?.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["style", "class"],
    });
    if (document.head) {
      mutationObserver?.observe(document.head, { childList: true });
    }
    stopShortRootRemWatch = () => {
      window.removeEventListener("resize", notifyShortRootRemListeners);
      mutationObserver?.disconnect();
    };
  }
  return () => {
    shortRootRemListeners.delete(listener);
    if (shortRootRemListeners.size === 0 && stopShortRootRemWatch !== null) {
      stopShortRootRemWatch();
      stopShortRootRemWatch = null;
    }
  };
}

function matchesShortRootRem(): boolean {
  if (typeof window === "undefined" || typeof document === "undefined") return false;
  const rootFontSize = Number.parseFloat(window.getComputedStyle(document.documentElement).fontSize);
  return Number.isFinite(rootFontSize)
    && rootFontSize > 0
    && window.innerHeight < NARROW_BREAKPOINT_REM * rootFontSize;
}

function serverFalse(): boolean {
  return false;
}

/** True right now when viewport height falls below the shared `40rem` breakpoint (including root text resize). */
export function isShortViewportNow(): boolean {
  if (typeof window === "undefined") return false;
  const mediaMatches = typeof window.matchMedia === "function" && window.matchMedia(SHORT_MEDIA_QUERY).matches;
  return mediaMatches || matchesShortRootRem();
}

/** True right now when `Page` and `SplitView` unpin the header so the whole page scrolls. */
export function isAutoHeightViewportNow(): boolean {
  if (typeof window === "undefined") return false;
  const narrowMatches = typeof window.matchMedia === "function" && window.matchMedia(NARROW_MEDIA_QUERY).matches;
  return narrowMatches || isShortViewportNow();
}

/** True below 640 px (`40rem`), where register rows and page header actions stack. */
export function useIsNarrow(): boolean {
  return useMediaQuery(NARROW_MEDIA_QUERY);
}

/**
 * True when viewport height falls below the shared `40rem` (`640 px` at 16 px root) breakpoint,
 * covering 200% browser zoom (e.g. 720×450 and 960×540 CSS px) and 200% root text resize.
 */
export function useIsShortViewport(): boolean {
  const shortMedia = useMediaQuery(SHORT_MEDIA_QUERY);
  const shortRootRem = useSyncExternalStore(subscribeShortRootRem, matchesShortRootRem, serverFalse);
  return shortMedia || shortRootRem;
}

/** True when a page header should scroll with its content (`< 40rem` wide or `< 40rem` tall). */
export function useIsAutoHeightViewport(): boolean {
  const isNarrow = useIsNarrow();
  const isShort = useIsShortViewport();
  return isNarrow || isShort;
}

/** True below 1024 px (`64rem`), where the side rail collapses to the mobile drawer and splits stack. */
export function useIsCompact(): boolean {
  return useMediaQuery(COMPACT_MEDIA_QUERY);
}
