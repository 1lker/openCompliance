import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, type ReactNode } from "react";
import { formatCount } from "../format";
import { PanelSurfaceContext } from "./panelSurface";

export type PeekBlockProps = {
  /** Block heading: an `h3` read as level 2 (DESIGN 4.2, LAYOUT-SPEC §3), drawn as the `label` step like a Region title. */
  title?: string;
  /** How many records the block lists: grey after the title, as in a `Region`. */
  count?: number;
  /** Optional actions placed at the end of the block heading row. */
  actions?: ReactNode;
  /** Draws the block's card frame without a heading, for text that needs no title (a check's summary). */
  isFramed?: boolean;
  children?: ReactNode;
};

/**
 * One block inside a peek (`InfoDrawer` or `PeekPanel`, LAYOUT-SPEC §1, §2 and §3, [T:incident-console:427, 481]):
 * `VStack gap={2}` binding the block heading and its content. The heading is the `label` step (14 / 20) at semibold
 * weight, so it stands clear of the 14 px body text under it and stays quieter than the panel title above it. A titled
 * block that follows other content in the peek opens with a hairline (`.oc-peek-block` in `ui.css`), so the peek reads
 * as facts, then one section after another, as Linear's issue panel does.
 */
export function PeekBlock({ title, count, actions, isFramed = false, children }: PeekBlockProps) {
  const headingId = useId();
  const name = <Text as="h3" aria-level={2} type="label" weight="semibold" display="block" id={headingId}>{title}</Text>;
  const heading = count === undefined ? name : (
    <HStack gap={2} vAlign="center">
      {name}
      <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(count)}</Text>
    </HStack>
  );
  return (
    <VStack as={title ? "section" : "div"} gap={3} className={title || isFramed ? "oc-peek-block" : undefined} aria-labelledby={title ? headingId : undefined}>
      {title && (
        actions ? (
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            {heading}
            {actions}
          </HStack>
        ) : (
          heading
        )
      )}
      {title ? <PanelSurfaceContext.Provider value="card">{children}</PanelSurfaceContext.Provider> : children}
    </VStack>
  );
}
