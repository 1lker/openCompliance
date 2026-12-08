import { Divider } from "@astryxdesign/core/Divider";
import { Layout, LayoutContent, LayoutPanel } from "@astryxdesign/core/Layout";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import "../ui.css";
import { useShellPageContext } from "./PageContext";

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
 * Responsive contract:
 * - >= 1024 px (`!useIsCompact()`): list in `LayoutContent padding={6}`, resizable `LayoutPanel`
 *   in `end` (`useResizable` seeded to 58% of the split surface width, clamped so the list keeps
 *   at least 440 px) with `ResizeHandle isReversed hasDivider`.
 * - < 1024 px (`useIsCompact()`): single scrolling `LayoutContent padding={6}` stacking list,
 *   `Divider`, and detail in reading order so keyboard flow and auto-selected checks stay usable.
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

  if (isCompact) {
    if (embedded) {
      return (
        <VStack gap={6}>
          {notice}
          {list}
          {detail && (
            <>
              <Divider />
              {detail}
            </>
          )}
        </VStack>
      );
    }
    return (
      <LayoutContent padding={6} isScrollable={!isNarrow}>
        <VStack gap={6} className={isNarrow ? "oc-page-body-narrow" : undefined}>
          {shell?.banners}
          {notice}
          {list}
          {detail && (
            <>
              <Divider />
              {detail}
            </>
          )}
        </VStack>
      </LayoutContent>
    );
  }

  if (embedded) {
    return (
      <div ref={containerRef} className="oc-split-surface oc-split-embedded">
        <Layout
          height="auto"
          content={(
            <LayoutContent padding={0} isScrollable={false}>
              <VStack gap={6} className={detail ? "oc-split-embedded-list" : undefined}>
                {notice}
                {list}
              </VStack>
            </LayoutContent>
          )}
          end={detail ? (
            <>
              <ResizeHandle
                direction="horizontal"
                isReversed
                hasDivider
                pillPlacement="end"
                resizable={pane.props}
                label={resizeLabel}
              />
              <LayoutPanel
                resizable={pane.props}
                padding={0}
                isScrollable={false}
                role="complementary"
                label={detailLabel}
              >
                <div className="oc-split-embedded-detail">{detail}</div>
              </LayoutPanel>
            </>
          ) : undefined}
        />
      </div>
    );
  }

  return (
    <div ref={containerRef} className="oc-split-surface">
      <Layout
        height="fill"
        content={(
          <LayoutContent padding={6}>
            <VStack gap={6}>
              {shell?.banners}
              {notice}
              {list}
            </VStack>
          </LayoutContent>
        )}
        end={detail ? (
          <>
            <ResizeHandle
              direction="horizontal"
              isReversed
              hasDivider
              pillPlacement="end"
              resizable={pane.props}
              label={resizeLabel}
            />
            <LayoutPanel
              resizable={pane.props}
              padding={6}
              isScrollable
              role="complementary"
              label={detailLabel}
            >
              {detail}
            </LayoutPanel>
          </>
        ) : undefined}
      />
    </div>
  );
}
