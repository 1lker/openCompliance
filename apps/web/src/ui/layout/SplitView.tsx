import { Divider } from "@astryxdesign/core/Divider";
import { LayoutContent, LayoutPanel } from "@astryxdesign/core/Layout";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import "../ui.css";
import { useShellPageContext } from "./PageContext";
import "./split-view.css";

const PANE_DEFAULT_SHARE = 0.58;
const PANE_MIN_WIDTH = 320;
const LIST_MIN_WIDTH = 320;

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
  const [surfaceWidth, setSurfaceWidth] = useState(0);
  const hasUserMovedPane = useRef(false);
  const isPlacingPane = useRef(false);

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

  const rootClassName = [
    "oc-split-surface",
    embedded ? "oc-split-embedded" : undefined,
    !embedded && isNarrow ? "oc-split-narrow" : undefined,
  ].filter(Boolean).join(" ");

  const panesClassName = [
    "oc-split-panes",
    isCompact ? "oc-split-panes-compact" : undefined,
    !embedded && isCompact && isNarrow ? "oc-page-body-narrow" : undefined,
  ].filter(Boolean).join(" ");

  return (
    <div ref={containerRef} className={rootClassName}>
      <div className={panesClassName}>
        <div className="oc-split-list-pane">
          <LayoutContent padding={embedded ? 0 : 6} isScrollable={!embedded && !isCompact}>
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
              embedded ? (
                <Divider />
              ) : (
                <div className="oc-split-compact-divider">
                  <Divider />
                </div>
              )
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
