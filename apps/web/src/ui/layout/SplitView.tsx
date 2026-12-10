import { Divider } from "@astryxdesign/core/Divider";
import { LayoutContent, LayoutPanel } from "@astryxdesign/core/Layout";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { COMPACT_MEDIA_QUERY, NARROW_MEDIA_QUERY, useIsCompact, useIsNarrow } from "../breakpoints";
import "../ui.css";
import { useShellPageContext } from "./PageContext";

const PANE_DEFAULT_SHARE = 0.58;
const PANE_MIN_WIDTH = 320;
const LIST_MIN_WIDTH = 320;

type SplitScrollMode = "desktop" | "compact" | "narrow";

function readLiveScrollMode(): SplitScrollMode {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "desktop";
  if (window.matchMedia(NARROW_MEDIA_QUERY).matches) return "narrow";
  if (window.matchMedia(COMPACT_MEDIA_QUERY).matches) return "compact";
  return "desktop";
}

function setElementScrollTop(element: HTMLElement | null, top: number): void {
  if (!element) return;
  if (Math.abs(element.scrollTop - top) <= 0.5) return;
  if (typeof element.scrollTo === "function") {
    element.scrollTo({ top, behavior: "instant" });
  } else {
    element.scrollTop = top;
  }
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
   * (no duplicate outer `LayoutContent` padding or nested scrollbars).
   */
  embedded?: boolean;
};

/**
 * Split workspace frame (LAYOUT-SPEC §2, §3 and §6, [T:table-inbox:2213-2251, 2795-2825], [side]).
 *
 * Keeps the list and detail subtrees in one stable React tree across the 1024 px breakpoint so
 * open overlays (such as FormDrawers with unsaved input) and focus survive window resizes.
 *
 * Responsive contract:
 * - >= 1024 px (`!useIsCompact()`): list in `LayoutContent padding={6}`, resizable `LayoutPanel`
 *   at the inline end (`useResizable` seeded to 58% of the split surface width, clamped so the list
 *   keeps at least 320 px) with `ResizeHandle isReversed hasDivider`.
 * - < 1024 px (`useIsCompact()`): single scrolling stack ordering list, `Divider`, and detail in
 *   reading order so keyboard flow and auto-selected checks stay usable.
 */
export function SplitView({
  list,
  detail,
  detailLabel,
  resizeLabel = `Resize ${detailLabel.toLowerCase()}`,
  notice,
  embedded = false,
}: SplitViewProps) {
  const isCompact = useIsCompact();
  const isNarrow = useIsNarrow();
  const shell = useShellPageContext();
  const containerRef = useRef<HTMLDivElement>(null);
  const panesRef = useRef<HTMLDivElement>(null);
  const listScrollRef = useRef<HTMLDivElement>(null);
  const [surfaceWidth, setSurfaceWidth] = useState(0);
  const hasUserMovedPane = useRef(false);
  const isPlacingPane = useRef(false);

  const scrollMode: SplitScrollMode | null = embedded
    ? null
    : !isCompact
      ? "desktop"
      : isNarrow
        ? "narrow"
        : "compact";
  const activeScrollModeRef = useRef<SplitScrollMode | null>(scrollMode);
  const isRestoringScrollRef = useRef(false);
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

  // Capture any not-yet-flushed scroll offset synchronously before React commits the mode flip
  // (where overflow: visible / hidden resets scrollTop to 0).
  const prevScrollMode = activeScrollModeRef.current;
  if (!embedded && prevScrollMode !== null && scrollMode !== null && prevScrollMode !== scrollMode) {
    if (prevScrollMode === "desktop") {
      const listTop = listScrollRef.current?.scrollTop ?? 0;
      const detailTop = getDetailScrollEl()?.scrollTop ?? 0;
      savedScrollRef.current.desktop = {
        list: Math.max(savedScrollRef.current.desktop.list, listTop),
        detail: Math.max(savedScrollRef.current.desktop.detail, detailTop),
      };
    } else if (prevScrollMode === "compact") {
      const compactTop = panesRef.current?.scrollTop ?? 0;
      savedScrollRef.current.compact = Math.max(savedScrollRef.current.compact, compactTop);
    } else if (prevScrollMode === "narrow") {
      const shellTop = getShellScrollEl()?.scrollTop ?? 0;
      savedScrollRef.current.narrow = Math.max(savedScrollRef.current.narrow, shellTop);
    }
  }

  useEffect(() => {
    const el = containerRef.current;
    if (!el || isCompact) return;
    const measure = () => setSurfaceWidth(el.getBoundingClientRect().width);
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
    if (isCompact || hasUserMovedPane.current || surfaceWidth <= 0) return;
    const target = Math.min(
      Math.round(surfaceWidth * PANE_DEFAULT_SHARE),
      Math.max(PANE_MIN_WIDTH, Math.floor(surfaceWidth - LIST_MIN_WIDTH)),
    );
    isPlacingPane.current = true;
    resizePane(target);
    isPlacingPane.current = false;
  }, [isCompact, surfaceWidth, resizePane]);

  const hasDetail = Boolean(detail);
  useEffect(() => {
    if (embedded || scrollMode === null) return;
    if (scrollMode === "desktop") {
      const listEl = listScrollRef.current;
      const detailEl = getDetailScrollEl();
      const onListScroll = () => {
        if (isRestoringScrollRef.current || readLiveScrollMode() !== "desktop" || !listEl) return;
        savedScrollRef.current.desktop.list = listEl.scrollTop;
      };
      const onDetailScroll = () => {
        if (isRestoringScrollRef.current || readLiveScrollMode() !== "desktop" || !detailEl) return;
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
        if (isRestoringScrollRef.current || readLiveScrollMode() !== "compact" || !panesEl) return;
        savedScrollRef.current.compact = panesEl.scrollTop;
      };
      panesEl?.addEventListener("scroll", onCompactScroll, { passive: true });
      return () => panesEl?.removeEventListener("scroll", onCompactScroll);
    }
    const shellEl = getShellScrollEl();
    const onNarrowScroll = () => {
      if (isRestoringScrollRef.current || readLiveScrollMode() !== "narrow" || !shellEl) return;
      savedScrollRef.current.narrow = shellEl.scrollTop;
    };
    shellEl?.addEventListener("scroll", onNarrowScroll, { passive: true });
    return () => shellEl?.removeEventListener("scroll", onNarrowScroll);
  }, [embedded, scrollMode, hasDetail, getDetailScrollEl, getShellScrollEl]);

  useLayoutEffect(() => {
    const previous = activeScrollModeRef.current;
    activeScrollModeRef.current = scrollMode;
    if (embedded || previous === null || scrollMode === null || previous === scrollMode) {
      return;
    }

    const applySaved = () => {
      if (scrollMode === "desktop") {
        const listEl = listScrollRef.current;
        const detailEl = getDetailScrollEl();
        setElementScrollTop(listEl, savedScrollRef.current.desktop.list);
        setElementScrollTop(detailEl, savedScrollRef.current.desktop.detail);
        return {
          list: listEl?.scrollTop ?? 0,
          detail: detailEl?.scrollTop ?? 0,
          single: 0,
        };
      }
      if (scrollMode === "compact") {
        const panesEl = panesRef.current;
        setElementScrollTop(panesEl, savedScrollRef.current.compact);
        return { list: 0, detail: 0, single: panesEl?.scrollTop ?? 0 };
      }
      const shellEl = getShellScrollEl();
      setElementScrollTop(shellEl, savedScrollRef.current.narrow);
      return { list: 0, detail: 0, single: shellEl?.scrollTop ?? 0 };
    };

    isRestoringScrollRef.current = true;
    const applied = applySaved();

    let cancelled = false;
    let rafId: number | null = null;
    let clearRafId: number | null = null;
    const cancel = () => {
      if (cancelled) return;
      cancelled = true;
      isRestoringScrollRef.current = false;
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      if (clearRafId !== null) window.cancelAnimationFrame(clearRafId);
      rafId = null;
      clearRafId = null;
      window.removeEventListener("wheel", cancel, true);
      window.removeEventListener("touchstart", cancel, true);
      window.removeEventListener("pointerdown", cancel, true);
    };

    window.addEventListener("wheel", cancel, { capture: true, passive: true });
    window.addEventListener("touchstart", cancel, { capture: true, passive: true });
    window.addEventListener("pointerdown", cancel, { capture: true, passive: true });

    rafId = window.requestAnimationFrame(() => {
      rafId = null;
      if (cancelled) return;
      let needsSecondPass = false;
      if (scrollMode === "desktop") {
        const listEl = listScrollRef.current;
        const detailEl = getDetailScrollEl();
        if (listEl) {
          if (Math.abs(listEl.scrollTop - applied.list) > 1) {
            savedScrollRef.current.desktop.list = listEl.scrollTop;
          } else if (applied.list < savedScrollRef.current.desktop.list - 1) {
            setElementScrollTop(listEl, savedScrollRef.current.desktop.list);
            needsSecondPass = true;
          }
        }
        if (detailEl) {
          if (Math.abs(detailEl.scrollTop - applied.detail) > 1) {
            savedScrollRef.current.desktop.detail = detailEl.scrollTop;
          } else if (applied.detail < savedScrollRef.current.desktop.detail - 1) {
            setElementScrollTop(detailEl, savedScrollRef.current.desktop.detail);
            needsSecondPass = true;
          }
        }
      } else if (scrollMode === "compact") {
        const panesEl = panesRef.current;
        if (panesEl) {
          if (Math.abs(panesEl.scrollTop - applied.single) > 1) {
            savedScrollRef.current.compact = panesEl.scrollTop;
          } else if (applied.single < savedScrollRef.current.compact - 1) {
            setElementScrollTop(panesEl, savedScrollRef.current.compact);
            needsSecondPass = true;
          }
        }
      } else {
        const shellEl = getShellScrollEl();
        if (shellEl) {
          if (Math.abs(shellEl.scrollTop - applied.single) > 1) {
            savedScrollRef.current.narrow = shellEl.scrollTop;
          } else if (applied.single < savedScrollRef.current.narrow - 1) {
            setElementScrollTop(shellEl, savedScrollRef.current.narrow);
            needsSecondPass = true;
          }
        }
      }

      if (needsSecondPass) {
        clearRafId = window.requestAnimationFrame(() => {
          clearRafId = null;
          cancel();
        });
      } else {
        cancel();
      }
    });

    return cancel;
  }, [embedded, scrollMode, getDetailScrollEl, getShellScrollEl]);

  const rootClassName = [
    "oc-split-surface",
    embedded ? "oc-split-embedded" : undefined,
    !embedded && isNarrow ? "oc-split-narrow" : undefined,
  ].filter(Boolean).join(" ");

  const panesClassName = [
    "oc-split-panes",
    isCompact ? "oc-split-panes-compact" : undefined,
    !embedded && isNarrow ? "oc-page-body-narrow" : undefined,
  ].filter(Boolean).join(" ");

  return (
    <div ref={containerRef} className={rootClassName}>
      <div
        ref={panesRef}
        className={panesClassName}
        data-oc-page-scroller={scrollMode === "compact" ? "true" : undefined}
      >
        <div className="oc-split-list-pane">
          <LayoutContent ref={listScrollRef} padding={embedded ? 0 : 6} isScrollable={!embedded && !isCompact}>
            <VStack gap={6} className={embedded && !isCompact && detail ? "oc-split-embedded-list" : undefined}>
              {!embedded && shell?.banners}
              {notice}
              {list}
            </VStack>
          </LayoutContent>
        </div>
        {detail && (
          <>
            {isCompact ? (
              <div className="oc-split-compact-divider">
                <Divider />
              </div>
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
              resizable={isCompact ? undefined : pane.props}
              width={isCompact ? "100%" : undefined}
              padding={embedded ? 0 : 6}
              isScrollable={!embedded && !isCompact}
              role="complementary"
              label={detailLabel}
            >
              {embedded ? (
                <div className={isCompact ? undefined : "oc-split-embedded-detail"}>{detail}</div>
              ) : (
                detail
              )}
            </LayoutPanel>
          </>
        )}
      </div>
    </div>
  );
}
