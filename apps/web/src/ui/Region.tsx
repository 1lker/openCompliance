import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, type ReactNode } from "react";
import { Actions } from "./layout/Actions";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";

/**
 * A headed region of a page (LAYOUT-SPEC §1 and §3, DESIGN 4.1 and 4.2):
 * - Heading row → content: `gap={4}` ([T:work-item-detail:485], [T:settings:130, 151], [T:detail-page:327])
 * - Title → description: `gap={1}` ([T:settings:143], [spacing] Rhythm)
 * - Heading row: single stable DOM structure inside `.oc-region-title-row` ([T:work-item-detail:349])
 *   with `.oc-region-heading` (title/meta + optional description) and `.oc-region-tools` (actions + menu).
 * - Description: `<Text color="secondary">` at body size (LAYOUT-SPEC §4)
 * - Absorbs `ActionRegion`: uses wrapping flexbox from `40rem` (640 px) up so actions wrap under the
 *   heading when space is tight while keeping the heading's minimum width, and CSS Grid below `40rem`
 *   so `actions` stack at full width while `menu` stays inline on row 1 — without remounting or dropping
 *   focus/open menus.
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
  /** 3 only for a region inside another region, 4 only for a region inside one of those. */
  level?: 2 | 3 | 4;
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
  const heading = (
    <Heading level={level} id={id} tabIndex={isFocusTarget ? -1 : undefined}>
      {title}
    </Heading>
  );
  const markedHeading = mark ? <Mark {...mark} size="lg">{heading}</Mark> : heading;
  const descriptionNode = description ? <Text color="secondary">{description}</Text> : null;
  const metaNode = meta ? (
    <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>
  ) : null;
  const titleGroup = metaNode ? (
    <HStack gap={2} vAlign="center" wrap="wrap" className="oc-region-title-group">
      {markedHeading}
      {metaNode}
    </HStack>
  ) : markedHeading;

  return (
    <VStack as="section" gap={4} aria-labelledby={id} aria-busy={ariaBusy} className="oc-region">
      <div className="oc-region-header">
        <div className="oc-region-title-row">
          <div className="oc-region-heading">
            <div className="oc-region-title">{titleGroup}</div>
            {descriptionNode && (
              <div className="oc-region-description">{descriptionNode}</div>
            )}
          </div>
          {(actions || menu) && (
            <div className="oc-region-tools">
              {actions && (
                <div className="oc-region-actions">
                  <Actions align="start" stretchBelow="narrow">
                    {actions}
                  </Actions>
                </div>
              )}
              {menu && (
                <div className="oc-region-menu">{menu}</div>
              )}
            </div>
          )}
        </div>
      </div>
      {children !== undefined && children !== null && children !== false && (
        <VStack gap={4}>{children}</VStack>
      )}
    </VStack>
  );
}
