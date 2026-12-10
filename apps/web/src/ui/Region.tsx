import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, type ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { Actions } from "./layout/Actions";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";

/**
 * A headed region of a page (LAYOUT-SPEC §1 and §3, DESIGN 4.1 and 4.2):
 * - Heading row → content: `gap={4}` ([T:work-item-detail:485], [T:settings:130, 151], [T:detail-page:327])
 * - Title → description: `gap={1}` ([T:settings:143], [spacing] Rhythm)
 * - Heading row: `HStack gap={2} justify="between" wrap="wrap"` ([T:work-item-detail:349]) with supporting
 *   `meta` beside the title in `.oc-region-title-group` and trailing `actions`/`menu` in `.oc-region-tools`
 * - Description: `<Text color="secondary">` at body size (LAYOUT-SPEC §4)
 * - Absorbs `ActionRegion`: below 640 px (`useIsNarrow`), `actions` stack under the heading at full width
 *   while `menu` stays at the end of the heading row.
 */
export function Region({
  title,
  mark,
  headingId,
  level = 2,
  meta,
  description,
  actions,
  menu,
  isFocusTarget = false,
  "aria-busy": ariaBusy,
  children,
}: {
  title: string;
  /** The framework or connector the region is about: its mark is drawn before the title, at the title's step. */
  mark?: MarkRef;
  /** A region that other views link to by fragment keeps a stable heading ID. */
  headingId?: string;
  /** 3 only for a region inside another region. */
  level?: 2 | 3;
  meta?: ReactNode;
  description?: ReactNode;
  /** Region-level secondary buttons or links. */
  actions?: ReactNode;
  /** Overflow MoreMenu that stays at the end of the heading row at every width. */
  menu?: ReactNode;
  /** Script moves focus to the title to announce the region; the title is never in the Tab order. */
  isFocusTarget?: boolean;
  /** Explicit busy state forwarded onto the region section when a region reports loading state. */
  "aria-busy"?: boolean;
  children?: ReactNode;
}) {
  const generatedId = useId();
  const id = headingId ?? generatedId;
  const narrow = useIsNarrow();
  const heading = (
    <Heading level={level} id={id} tabIndex={isFocusTarget ? -1 : undefined}>
      {title}
    </Heading>
  );
  const markedHeading = mark ? <Mark {...mark} size="lg">{heading}</Mark> : heading;
  const descriptionNode = description ? <Text color="secondary">{description}</Text> : null;
  const menuOnly = Boolean(menu) && (narrow || !actions);
  const inlineActions = narrow ? menu : (
    (actions || menu) ? (
      <Actions align="end">
        {actions}
        {menu}
      </Actions>
    ) : undefined
  );
  const metaNode = meta ? (
    <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>
  ) : null;
  const titleGroup = metaNode ? (
    <HStack gap={2} vAlign="center" wrap="wrap" className="oc-region-title-group">
      {markedHeading}
      {metaNode}
    </HStack>
  ) : markedHeading;
  const tools = inlineActions ? (
    <HStack gap={2} vAlign="center" wrap="wrap" className="oc-region-tools">
      {inlineActions}
    </HStack>
  ) : null;

  return (
    <VStack as="section" gap={4} aria-labelledby={id} aria-busy={ariaBusy} className="oc-region">
      <VStack gap={1} className="oc-region-header">
        {!narrow && descriptionNode && Boolean(actions) ? (
          <HStack
            gap={2}
            justify="between"
            vAlign="start"
            wrap="wrap"
            className={menuOnly ? "oc-region-title-row oc-region-menu-only" : "oc-region-title-row"}
          >
            <VStack gap={1} className="oc-region-heading">
              {titleGroup}
              {descriptionNode}
            </VStack>
            {tools}
          </HStack>
        ) : (
          <>
            <HStack
              gap={2}
              justify="between"
              vAlign="center"
              wrap="wrap"
              className={menuOnly ? "oc-region-title-row oc-region-menu-only" : "oc-region-title-row"}
            >
              {titleGroup}
              {tools}
              {narrow && actions && !descriptionNode && (
                <div className="oc-region-narrow-actions">
                  <Actions stretchBelow="narrow">{actions}</Actions>
                </div>
              )}
            </HStack>
            {descriptionNode}
          </>
        )}
      </VStack>
      {narrow && actions && descriptionNode && (
        <Actions stretchBelow="narrow">{actions}</Actions>
      )}
      {children !== undefined && children !== null && children !== false && (
        <VStack gap={4}>{children}</VStack>
      )}
    </VStack>
  );
}
