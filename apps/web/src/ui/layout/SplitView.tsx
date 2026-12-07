import { Divider } from "@astryxdesign/core/Divider";
import { Layout, LayoutContent, LayoutPanel } from "@astryxdesign/core/Layout";
import { ResizeHandle, useResizable } from "@astryxdesign/core/Resizable";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsCompact } from "../breakpoints";
import { useShellPageContext } from "./PageContext";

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
};

/**
 * Split workspace frame (LAYOUT-SPEC §2, §3 and §6, [T:table-inbox:2213-2215, 2795-2825], [side]).
 *
 * Responsive contract:
 * - >= 1024 px (`!useIsCompact()`): list in `LayoutContent padding={6}`, resizable `LayoutPanel`
 *   in `end` (`useResizable({ defaultSize: "58%" })`) with `ResizeHandle isReversed hasDivider`.
 * - < 1024 px (`useIsCompact()`): single scrolling `LayoutContent padding={6}` stacking list,
 *   `Divider`, and detail in reading order so keyboard flow and auto-selected checks stay usable.
 */
export function SplitView({
  list,
  detail,
  detailLabel,
  resizeLabel = `Resize ${detailLabel.toLowerCase()}`,
  notice,
}: SplitViewProps) {
  const isCompact = useIsCompact();
  const shell = useShellPageContext();
  const pane = useResizable({ defaultSize: "58%", minSize: 320 });

  if (isCompact) {
    return (
      <Layout
        height="fill"
        content={(
          <LayoutContent padding={6}>
            <VStack gap={6}>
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
        )}
      />
    );
  }

  return (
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
  );
}
