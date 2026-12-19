import { Divider } from "@astryxdesign/core/Divider";
import { LayoutContent, LayoutPanel } from "@astryxdesign/core/Layout";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import {
  COMPACT_MEDIA_QUERY,
  isAutoHeightViewportNow,
  NARROW_BREAKPOINT_PX,
  useIsAutoHeightViewport,
  useIsCompact,
} from "../breakpoints";
import {
  SCROLL_EPSILON_PX,
  SCROLL_RESTORE_SETTLE_MS,
  SCROLL_RESTORE_TIMEOUT_MS,
  setElementScrollTop,
  USER_SCROLL_KEYS,
} from "../scrollRestore";
import "../ui.css";
import { useShellPageContext } from "./PageContext";
import { PageHostProvider } from "./PageHostContext";
import { i18n } from "../../i18n";
import { translate as commonText } from "../../i18n/common";

const PANE_DEFAULT_SHARE = 0.58;
const PANE_MIN_WIDTH = 320;
const LIST_MIN_WIDTH = 320;
const SPLIT_MIN_WIDTH = LIST_MIN_WIDTH + PANE_MIN_WIDTH;
/** The block size the page's scroller shows, set on an embedded split for its sticky reading pane (ui.css). */
const VISIBLE_BLOCK = "--oc-split-visible-block";

type SplitScrollMode = "desktop" | "compact" | "narrow";

function readLiveScrollMode(isTooNarrowForSplit: boolean): SplitScrollMode {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "desktop";
  if (isAutoHeightViewportNow()) return "narrow";
  if (window.matchMedia(COMPACT_MEDIA_QUERY).matches || isTooNarrowForSplit) return "compact";
  return "desktop";
}

export type SplitViewProps = {
  /** Primary list pane (left at >= 1024 px, first when stacked below 1024 px). */
  list: ReactNode;
  /** Reading pane (right resizable LayoutPanel at >= 1024 px, below the list with a Divider below 1024 px). */
  detail?: ReactNode;
  /** Accessible label for the reading pane landmark. */
  detailLabel: string;
  /** Accessible label for the resize handle. */
  resizeLabel?: string;
  /** Optional page-level banner rendered at the top of the list region. */
  notice?: ReactNode;
  /**
   * When true, renders as an embedded split section inside an existing `Page` `LayoutContent`
   * (no duplicate outer `LayoutContent` padding). Side by side, the list scrolls with the page and the
   * reading pane stays in view beside it; a reading pane taller than the visible page scrolls on its own.
   */
  embedded?: boolean;
  /**
   * Names the record the reading pane shows. When it changes, a scroll restore in progress stops,
   * the reading pane's saved desktop offset is forgotten and the pane returns to its top, so one
   * record's position is never applied to another.
   */
  detailKey?: string;
  /**
   * How the list and detail arrange while the split is stacked (see the responsive contract below):
   * - `"stack"` (default): list, divider, and detail stack vertically in reading order.
   * - `"replace"`: while `detail` is present, the whole list pane (its heading, filters and list) stays
   *   mounted in React but is hidden, so the detail replaces it (DESIGN.md pattern 14) and the list keeps
   *   its state for the way back.
   */
  compactLayout?: "stack" | "replace";
  /** Notifies the caller when the split enters or leaves its collapsed (non-side-by-side) layout. */
  onCollapsedChange?: (collapsed: boolean) => void;
};

/**
 * Split workspace frame (LAYOUT-SPEC §2, §3 and §6, [T:table-inbox:2213-2251, 2795-2825], [side]).
 *
 * Keeps the list and detail subtrees in one stable React tree across the 1024 px breakpoint so
 * open overlays (such as FormDrawers with unsaved input) and focus survive window resizes.
 *
 * Responsive contract:
 * - Side by side when the viewport is at least 1024 px (`!useIsCompact()`) and the split's own surface is
 *   at least as wide as both pane floors (`LIST_MIN_WIDTH + PANE_MIN_WIDTH`, measured live): list in
 *   `LayoutContent padding={6}`, resizable `LayoutPanel` at the inline end (`useResizable` seeded to 58% of
 *   the surface width, clamped so the list keeps at least 320 px) with `ResizeHandle isReversed hasDivider`.
 *   While that pane is narrower than 640 px (`NARROW_BREAKPOINT_PX`), registers inside it use their stacked
 *   narrow rows (`isNarrowPane`). The list pane follows the same rule with its own width, so a register placed in the
 *   list beside an open detail stacks its rows rather than clipping its columns. The list pane's box is also a size
 *   container (`oc-pane`, `ui.css`): a `ListRow` in a list narrower than 20rem puts its status under its title, as on
 *   a phone, whatever the window's width (`layout/page.css`).
 * - Stacked below 1024 px, or when the surface is narrower than both pane floors: one scrolling stack ordering
 *   list, `Divider`, and detail in reading order, or, with `compactLayout="replace"`, the detail in place of the list.
 */
export function SplitView({
  list,
  detail,
  detailLabel,
  resizeLabel = commonText("splitView.resize", { label: detailLabel, lowerLabel: detailLabel.toLocaleLowerCase(i18n.language) }),
  notice,
  embedded = false,
  detailKey,
  compactLayout = "stack",
  onCollapsedChange,
}: SplitViewProps) {
  const isCompact = useIsCompact();
  const isAutoHeight = useIsAutoHeightViewport();
  const shell = useShellPageContext();
  const containerRef = useRef<HTMLDivElement>(null);
  const panesRef = useRef<HTMLDivElement>(null);
  const listScrollRef = useRef<HTMLDivElement>(null);
  const [surfaceWidth, setSurfaceWidth] = useState(0);
  const hasUserMovedPane = useRef(false);
  const isPlacingPane = useRef(false);
  const onCollapsedChangeRef = useRef(onCollapsedChange);
  onCollapsedChangeRef.current = onCollapsedChange;

  const hasDetail = Boolean(detail);
  const isTooNarrowForSplit = !isCompact && surfaceWidth > 0 && surfaceWidth < SPLIT_MIN_WIDTH;
  const isStacked = isCompact || isTooNarrowForSplit;
  const isTooNarrowRef = useRef(isTooNarrowForSplit);
  isTooNarrowRef.current = isTooNarrowForSplit;

  useLayoutEffect(() => {
    onCollapsedChangeRef.current?.(isStacked);
  }, [isStacked]);

  const scrollMode: SplitScrollMode | null = embedded
    ? null
    : isAutoHeight
      ? "narrow"
      : isStacked
        ? "compact"
        : "desktop";
  const activeScrollModeRef = useRef<SplitScrollMode | null>(scrollMode);
  const isRestoringScrollRef = useRef(false);
  const stopRestoreRef = useRef<(() => void) | null>(null);
  const detailKeyRef = useRef(detailKey);
  const savedScrollRef = useRef({
    desktop: { list: 0, detail: 0 },
    compact: 0,
    narrow: 0,
  });

  const getDetailScrollEl = useCallback(
    () => panesRef.current?.querySelector<HTMLElement>(':scope > [role="complementary"]') ?? null,
    [],
  );
  const getShellScrollEl = useCallback(
    () => containerRef.current?.closest<HTMLElement>('[role="main"]') ?? null,
    [],
  );

  useLayoutEffect(() => {
    const el = containerRef.current;
    if (!el || isCompact) {
      setSurfaceWidth(0);
      return;
    }
    const measure = () => {
      const next = Math.round(el.getBoundingClientRect().width);
      setSurfaceWidth((prev) => (prev === next ? prev : next));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [isCompact]);

  const onPaneSizeChange = useCallback(() => {
    if (isPlacingPane.current) return;
    hasUserMovedPane.current = true;
  }, []);

  const maxPaneSize = surfaceWidth > 0 ? Math.max(PANE_MIN_WIDTH, Math.floor(surfaceWidth - LIST_MIN_WIDTH)) : undefined;
  const pane = useResizable({
    defaultSize: "58%",
    minSize: PANE_MIN_WIDTH,
    maxSize: maxPaneSize,
    onSizeChange: onPaneSizeChange,
  });

  const { resize: resizePane } = pane;
  useLayoutEffect(() => {
    if (isStacked || hasUserMovedPane.current || surfaceWidth <= 0) return;
    const target = Math.min(
      Math.round(surfaceWidth * PANE_DEFAULT_SHARE),
      Math.max(PANE_MIN_WIDTH, Math.floor(surfaceWidth - LIST_MIN_WIDTH)),
    );
    isPlacingPane.current = true;
    resizePane(target);
    isPlacingPane.current = false;
  }, [isStacked, surfaceWidth, resizePane]);

  const isListPaneNarrow =
    hasDetail && !isStacked && surfaceWidth > 0 && pane.size > 0 && surfaceWidth - pane.size < NARROW_BREAKPOINT_PX;
  const replaceListWithDetail = compactLayout === "replace" && isStacked && hasDetail;
  useEffect(() => {
    if (embedded || scrollMode === null) return;
    if (scrollMode === "desktop") {
      const listEl = listScrollRef.current;
      const detailEl = getDetailScrollEl();
      const onListScroll = () => {
        if (isRestoringScrollRef.current || readLiveScrollMode(isTooNarrowRef.current) !== "desktop" || !listEl) return;
        savedScrollRef.current.desktop.list = listEl.scrollTop;
      };
      const onDetailScroll = () => {
        if (isRestoringScrollRef.current || readLiveScrollMode(isTooNarrowRef.current) !== "desktop" || !detailEl) return;
        savedScrollRef.current.desktop.detail = detailEl.scrollTop;
      };
      listEl?.addEventListener("scroll", onListScroll, { passive: true });
      detailEl?.addEventListener("scroll", onDetailScroll, { passive: true });
      return () => {
        listEl?.removeEventListener("scroll", onListScroll);
        detailEl?.removeEventListener("scroll", onDetailScroll);
      };
    }
    if (scrollMode === "compact") {
      const panesEl = panesRef.current;
      const onCompactScroll = () => {
        if (isRestoringScrollRef.current || readLiveScrollMode(isTooNarrowRef.current) !== "compact" || !panesEl) return;
        savedScrollRef.current.compact = panesEl.scrollTop;
      };
      panesEl?.addEventListener("scroll", onCompactScroll, { passive: true });
      return () => panesEl?.removeEventListener("scroll", onCompactScroll);
    }
    const shellEl = getShellScrollEl();
    const onNarrowScroll = () => {
      if (isRestoringScrollRef.current || readLiveScrollMode(isTooNarrowRef.current) !== "narrow" || !shellEl) return;
      savedScrollRef.current.narrow = shellEl.scrollTop;
    };
    shellEl?.addEventListener("scroll", onNarrowScroll, { passive: true });
    return () => shellEl?.removeEventListener("scroll", onNarrowScroll);
  }, [embedded, scrollMode, hasDetail, getDetailScrollEl, getShellScrollEl]);

  // Runs before the restore below, so a record and a breakpoint changing together start from the
  // new record's top.
  useLayoutEffect(() => {
    if (detailKeyRef.current === detailKey) return;
    detailKeyRef.current = detailKey;
    stopRestoreRef.current?.();
    savedScrollRef.current.desktop.detail = 0;
    setElementScrollTop(getDetailScrollEl(), 0);
  }, [detailKey, getDetailScrollEl]);

  // Embedded and side by side, the reading pane is sticky in the page's scroller and no taller than
  // what that scroller shows, so it is told that height (the scroller's box without its padding).
  const keepsDetailInView = embedded && !isStacked && hasDetail;
  useLayoutEffect(() => {
    const surface = containerRef.current;
    if (!keepsDetailInView || !surface) return;
    let scroller = surface.parentElement;
    while (scroller && !/(auto|scroll)/.test(window.getComputedStyle(scroller).overflowY)) {
      scroller = scroller.parentElement;
    }
    if (!scroller) return;
    const page = scroller;
    const measure = () => {
      const style = window.getComputedStyle(page);
      const visible = page.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
      surface.style.setProperty(VISIBLE_BLOCK, `${Math.max(0, Math.round(visible))}px`);
    };
    measure();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    observer?.observe(page);
    return () => {
      observer?.disconnect();
      surface.style.removeProperty(VISIBLE_BLOCK);
    };
  }, [keepsDetailInView]);

  // Restores the panes' saved offsets after the layout crosses a breakpoint, by the rule page
  // restoration follows (`routes/scrollRestoration.ts`): it applies the offsets whenever the panes'
  // content changes, finishes on the frame after every offset is reached, and otherwise gives up
  // once the content has been still for the settle time or after the time bound. It never answers
  // a scroll event, and stops for good once the reader scrolls, presses a scroll key, points into
  // the panes or moves focus into them.
  useLayoutEffect(() => {
    const previous = activeScrollModeRef.current;
    activeScrollModeRef.current = scrollMode;
    if (embedded || previous === null || scrollMode === null || previous === scrollMode) {
      return;
    }

    const targets = scrollMode === "desktop"
      ? [
          { getEl: () => listScrollRef.current, target: savedScrollRef.current.desktop.list },
          { getEl: getDetailScrollEl, target: savedScrollRef.current.desktop.detail },
        ]
      : scrollMode === "compact"
        ? [{ getEl: () => panesRef.current, target: savedScrollRef.current.compact }]
        : [{ getEl: getShellScrollEl, target: savedScrollRef.current.narrow }];

    // Every pane starts at its saved offset. One saved at the top is left alone afterwards, so a
    // reflow in the other pane never snaps it back.
    for (const entry of targets) {
      setElementScrollTop(entry.getEl(), entry.target);
    }
    const pending = targets.filter((entry) => entry.target > SCROLL_EPSILON_PX);
    if (pending.length === 0) return;

    const surface = containerRef.current;
    isRestoringScrollRef.current = true;

    let finished = false;
    let rafId: number | null = null;
    let confirmRafId: number | null = null;
    let settleTimer: ReturnType<typeof setTimeout> | null = null;
    let timeoutTimer: ReturnType<typeof setTimeout> | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let mutationObserver: MutationObserver | null = null;
    const observed = new Set<Element>();

    const applyPending = () => {
      for (const entry of pending) {
        setElementScrollTop(entry.getEl(), entry.target);
      }
    };

    const isReached = () => pending.every((entry) => {
      const el = entry.getEl();
      return el !== null && Math.abs(el.scrollTop - entry.target) <= SCROLL_EPSILON_PX;
    });

    function clearSettleTimer() {
      if (settleTimer !== null) {
        clearTimeout(settleTimer);
        settleTimer = null;
      }
    }

    function finish() {
      if (finished) return;
      finished = true;
      isRestoringScrollRef.current = false;
      if (stopRestoreRef.current === finish) stopRestoreRef.current = null;
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      if (confirmRafId !== null) window.cancelAnimationFrame(confirmRafId);
      rafId = null;
      confirmRafId = null;
      clearSettleTimer();
      if (timeoutTimer !== null) {
        clearTimeout(timeoutTimer);
        timeoutTimer = null;
      }
      resizeObserver?.disconnect();
      resizeObserver = null;
      mutationObserver?.disconnect();
      mutationObserver = null;
      observed.clear();
      window.removeEventListener("wheel", onUserIntent, true);
      window.removeEventListener("touchstart", onUserIntent, true);
      window.removeEventListener("keydown", onUserIntent, true);
      window.removeEventListener("pointerdown", onUserIntent, true);
      window.removeEventListener("focusin", onUserIntent, true);
    }

    function isInRestoredArea(target: EventTarget | null) {
      if (!(target instanceof Node)) return false;
      if (surface?.contains(target)) return true;
      return pending.some((entry) => entry.getEl()?.contains(target) ?? false);
    }

    function onUserIntent(event: Event) {
      if (event.type === "keydown") {
        if (!USER_SCROLL_KEYS.has((event as KeyboardEvent).key)) return;
      } else if (event.type === "pointerdown" || event.type === "focusin") {
        // Covers a scrollbar drag, a text selection, a click on a record and a focus move,
        // including focus returning to an opener when a drawer closes.
        if (!isInRestoredArea(event.target)) return;
      }
      finish();
    }

    // Watches the panes and their current children; a child that replaces another is picked up
    // on the next attempt.
    function observeContent() {
      if (!resizeObserver) return;
      const wanted = new Set<Element>();
      if (surface) wanted.add(surface);
      for (const entry of pending) {
        const el = entry.getEl();
        if (!el) continue;
        wanted.add(el);
        for (const child of Array.from(el.children)) wanted.add(child);
      }
      for (const el of observed) {
        if (!wanted.has(el)) {
          resizeObserver.unobserve(el);
          observed.delete(el);
        }
      }
      for (const el of wanted) {
        if (!observed.has(el)) {
          resizeObserver.observe(el);
          observed.add(el);
        }
      }
    }

    function attempt() {
      rafId = null;
      if (finished) return;
      observeContent();
      applyPending();
      if (isReached()) {
        clearSettleTimer();
        if (confirmRafId === null) {
          confirmRafId = window.requestAnimationFrame(() => {
            confirmRafId = null;
            if (finished) return;
            if (isReached()) {
              finish();
            } else {
              scheduleAttempt();
            }
          });
        }
        return;
      }
      if (confirmRafId !== null) {
        window.cancelAnimationFrame(confirmRafId);
        confirmRafId = null;
      }
      clearSettleTimer();
      settleTimer = setTimeout(() => {
        settleTimer = null;
        if (finished) return;
        applyPending();
        finish();
      }, SCROLL_RESTORE_SETTLE_MS);
    }

    function scheduleAttempt() {
      if (finished || rafId !== null) return;
      rafId = window.requestAnimationFrame(attempt);
    }

    stopRestoreRef.current = finish;
    window.addEventListener("wheel", onUserIntent, { capture: true, passive: true });
    window.addEventListener("touchstart", onUserIntent, { capture: true, passive: true });
    window.addEventListener("keydown", onUserIntent, { capture: true, passive: true });
    window.addEventListener("pointerdown", onUserIntent, { capture: true, passive: true });
    window.addEventListener("focusin", onUserIntent, { capture: true });

    if (typeof ResizeObserver !== "undefined") {
      resizeObserver = new ResizeObserver(() => {
        if (finished) return;
        applyPending();
        scheduleAttempt();
      });
      observeContent();
    }
    if (typeof MutationObserver !== "undefined") {
      mutationObserver = new MutationObserver(scheduleAttempt);
      const roots = new Set<Node>();
      if (surface) roots.add(surface);
      for (const entry of pending) {
        const el = entry.getEl();
        if (el && !surface?.contains(el)) roots.add(el);
      }
      for (const root of roots) {
        mutationObserver.observe(root, { childList: true, subtree: true });
      }
    }

    timeoutTimer = setTimeout(() => {
      timeoutTimer = null;
      if (finished) return;
      applyPending();
      finish();
    }, SCROLL_RESTORE_TIMEOUT_MS);

    scheduleAttempt();

    return finish;
  }, [embedded, scrollMode, getDetailScrollEl, getShellScrollEl]);

  const rootClassName = [
    "oc-split-surface",
    embedded ? "oc-split-embedded" : undefined,
    !embedded && isAutoHeight ? "oc-split-narrow" : undefined,
  ].filter(Boolean).join(" ");

  const panesClassName = [
    "oc-split-panes",
    isStacked ? "oc-split-panes-compact" : undefined,
    !embedded && isAutoHeight ? "oc-page-body-narrow" : undefined,
  ].filter(Boolean).join(" ");

  const listPaneClassName = [
    "oc-split-list-pane",
    replaceListWithDetail ? "oc-split-pane-hidden" : undefined,
  ].filter(Boolean).join(" ");

  return (
    <div ref={containerRef} className={rootClassName}>
      <div
        ref={panesRef}
        className={panesClassName}
        data-oc-page-scroller={scrollMode === "compact" ? "true" : undefined}
      >
        <div className={listPaneClassName} hidden={replaceListWithDetail || undefined}>
          <LayoutContent ref={listScrollRef} padding={embedded ? 0 : 6} isScrollable={!embedded && !isStacked && !isAutoHeight}>
            <VStack gap={6} className={embedded && !isStacked && detail ? "oc-split-list-box oc-split-embedded-list" : "oc-split-list-box"}>
              {!embedded && shell?.banners}
              {notice}
              <PageHostProvider isNarrowPane={isListPaneNarrow}>{list}</PageHostProvider>
            </VStack>
          </LayoutContent>
        </div>
        {detail && (
          <>
            {isStacked ? (
              !replaceListWithDetail ? (
                <div className="oc-split-compact-divider">
                  <Divider />
                </div>
              ) : null
            ) : (
              <ResizeHandle
                direction="horizontal"
                isReversed
                hasDivider
                pillPlacement="end"
                resizable={pane.props}
                label={resizeLabel}
              />
            )}
            <LayoutPanel
              resizable={isStacked ? undefined : pane.props}
              width={isStacked ? "100%" : undefined}
              padding={embedded ? 0 : 6}
              isScrollable={!embedded && !isStacked && !isAutoHeight}
              role="complementary"
              label={detailLabel}
            >
              <PageHostProvider isNarrowPane={!isStacked && pane.size > 0 && pane.size < NARROW_BREAKPOINT_PX}>
                {embedded ? (
                  <div className={isStacked ? undefined : "oc-split-embedded-detail"}>{detail}</div>
                ) : (
                  detail
                )}
              </PageHostProvider>
            </LayoutPanel>
          </>
        )}
      </div>
    </div>
  );
}
