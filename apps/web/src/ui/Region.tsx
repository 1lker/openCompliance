import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { createContext, useContext, useId, type ReactNode } from "react";
import { useIsNarrow } from "./breakpoints";
import { EmptyStateHeadingLevel } from "./headingLevel";
import { Actions } from "./layout/Actions";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";
import { DescriptionTip, isTipDescription, visibleDescription } from "./DescriptionTip";

/** A page can reserve its heading bands for titles, counts and actions. */
export const RegionDescriptionPlacement = createContext<"header" | "body">("header");

/**
 * A headed region of a page (LAYOUT-SPEC §1 and §3, DESIGN 4.1 and 4.2):
 * - Title: claude.ai's section heading, 15 / 20 at weight 520 (`cds:font-size-heading`). Astryx has no 15 px step, so the
 *   title is the `label` step (14 / 20 / medium), the quiet form chosen on 12 Dec 2026. The element is still an `h2` (or `h3` for a
 *   region inside a region); only the size and weight differ from Astryx's `Heading` levels (20 / 28 semibold).
 * - A title that only repeats the tab right above it (`isTitleHidden`: a tab and a heading with the same words never sit together) stays the
 *   region's heading and accessible name in an Astryx `VisuallyHidden`, so the heading outline holds; the count,
 *   description and actions of the heading row stay where they are, and with none of them the content starts at once.
 * - Heading row → content: `gap={3}` (claude.ai 8 to 12)
 * - Title → description: `gap={1}` ([T:settings:143], [spacing] Rhythm)
 * - Heading row: single stable DOM structure inside `.oc-region-title-row` ([T:work-item-detail:349])
 *   with `.oc-region-heading` (title/meta + optional description) and `.oc-region-tools` (actions + menu).
 * - Controls in `.oc-region-tools`: the page header's height, 28 at a fine pointer from 640 px.
 * - Description: `<Text color="secondary">` at body size (LAYOUT-SPEC §4)
 * - Absorbs `ActionRegion`: a wrapping flexbox at every width, so whatever `actions` holds (one button, several, a
 *   SegmentedControl) sits at the end of the title's row when it fits and takes its own line under the title when it
 *   does not, without remounting or dropping focus/open menus. Below `40rem` (640 px) the count goes under the title
 *   and a description keeps its own line last.
 */
export function Region({
  title,
  mark,
  headingId,
  level = 2,
  isTitleHidden = false,
  meta,
  metaLabel,
  frameOnPhone = false,
  description,
  isDescriptionShown = false,
  notice,
  actions,
  pairActionsOnPhone = false,
  menu,
  selection,
  banner,
  isFocusTarget = false,
  "aria-busy": ariaBusy,
  children,
}: {
  title: string;
  /**
   * The title only repeats the tab or page title right above the region: it stays the region's heading for assistive
   * technology but is not drawn. Its count, description and actions keep their places.
   */
  isTitleHidden?: boolean;
  /** The framework or connector the region is about: its mark is drawn before the title, at the title's step. */
  mark?: MarkRef;
  /** A region that other views link to by fragment keeps a stable heading ID. */
  headingId?: string;
  /** 3 only for a region inside another region. */
  level?: 2 | 3;
  meta?: ReactNode;
  /** Optional label for a fact in the heading, aligned with nested totals in a phone frame. */
  metaLabel?: string;
  /** Keep the heading, facts and grouped rows in a single bordered section on phones. */
  frameOnPhone?: boolean;
  /** Help for the region: plain text shows behind an (i) after the title, an element stays under the title. */
  description?: ReactNode;
  /** The description is a caution the reader must see (a refused grant, a read-only warning): it stays drawn. */
  isDescriptionShown?: boolean;
  /** A current warning stays in the heading band even when the region also has general help. */
  notice?: string;
  /** Region-level secondary buttons or links. */
  actions?: ReactNode;
  /** Keep two labelled actions visible together under the section heading on small screens. */
  pairActionsOnPhone?: boolean;
  /** Overflow MoreMenu that stays at the end of the heading row at every width. */
  menu?: ReactNode;
  /**
   * The select-all `CheckboxInput` of a region whose rows carry a selection slot (`ListRow selection`): drawn before
   * the title in a slot of the same width, so the heading checkbox sits over the row checkboxes and the title over the
   * row titles.
   */
  selection?: ReactNode;
  /** A banner spanning the region, outside the inset for prose and rows. */
  banner?: ReactNode;
  /** Script moves focus to the title to announce the region; the title is never in the Tab order. */
  isFocusTarget?: boolean;
  /** Explicit busy state forwarded onto the region section when a region reports loading state. */
  "aria-busy"?: boolean;
  children?: ReactNode;
}) {
  const generatedId = useId();
  const id = headingId ?? generatedId;
  const headingTag = level === 2 ? "h2" : "h3";
  const narrow = useIsNarrow();
  const paired = pairActionsOnPhone && narrow && !!actions;
  const tabIndex = isFocusTarget ? -1 : undefined;
  const heading = isTitleHidden ? (
    <VisuallyHidden as={headingTag} id={id} tabIndex={tabIndex}>{title}</VisuallyHidden>
  ) : (
    <Text
      as={headingTag}
      type="label"
      weight={level === 2 ? "medium" : "semibold"}
      display="block"
      id={id}
      tabIndex={tabIndex}
    >
      {title}
    </Text>
  );
  const markedHeading = mark && !isTitleHidden ? <Mark {...mark} size="md">{heading}</Mark> : heading;
  // Plain help waits behind an (i) after a drawn title; a description with a link or a state, or under a hidden title,
  // stays in view.
  const tip = !isTitleHidden && !isDescriptionShown && isTipDescription(description)
    ? <DescriptionTip title={title} description={description} />
    : null;
  const shownDescription = tip ? null : isTitleHidden || isDescriptionShown ? description : visibleDescription(description);
  const descriptionInBody = useContext(RegionDescriptionPlacement) === "body" && !isTitleHidden;
  const descriptionNode = shownDescription ? <Text color="secondary">{shownDescription}</Text> : null;
  const bodyDescription = descriptionInBody ? descriptionNode : null;
  const hasBody = children !== undefined && children !== null && children !== false;
  const metaNode = meta ? (
    <Text type="supporting" color="secondary" hasTabularNumbers className={metaLabel ? "oc-region-fact" : undefined}>
      {metaLabel && <span>{metaLabel} </span>}{meta}
    </Text>
  ) : null;
  // A bare count stays at the end of the title's last line, also when the title wraps.
  const isCount = typeof meta === "number" || (typeof meta === "string" && /^\d+$/.test(meta));
  const titleGroup = metaNode || tip ? (
    <HStack gap={2} vAlign="center" wrap={isCount ? "nowrap" : "wrap"} className="oc-region-title-group" data-count={isCount || undefined}>
      {tip ? <div className="oc-region-title-line">{markedHeading}{tip}</div> : markedHeading}
      {metaNode}
    </HStack>
  ) : markedHeading;
  const hasHeaderRow = !isTitleHidden
    || Boolean(metaNode || descriptionNode || actions || menu)
    || selection !== undefined;

  return (
    <VStack
      as="section"
      gap={3}
      aria-labelledby={id}
      aria-busy={ariaBusy}
      className="oc-region"
      data-phone-frame={frameOnPhone || undefined}
      data-title-hidden={isTitleHidden ? "true" : undefined}
    >
      {!hasHeaderRow && heading}
      {hasHeaderRow && (
        <div className="oc-region-header">
          <div className="oc-region-title-row">
            <div className="oc-region-heading">
              <div className="oc-region-title" data-has-selection={selection !== undefined ? "true" : undefined}>
                {selection !== undefined && <span className="oc-region-select">{selection}</span>}
                {titleGroup}
              </div>
              {!descriptionInBody && descriptionNode && (
                <div className="oc-region-description">{descriptionNode}</div>
              )}
            </div>
            {(actions || menu) && (
              <div className="oc-region-tools">
                {actions && !paired && (
                  <div className="oc-region-actions">
                    <Actions align="start">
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
          {notice && <Text className="oc-region-notice">{notice}</Text>}
        </div>
      )}
      {paired && <div className="oc-region-action-pair">{actions}</div>}
      {banner}
      {(bodyDescription || hasBody) && (
        <VStack gap={4}>
          {bodyDescription && <div className="oc-region-body-description">{bodyDescription}</div>}
          <EmptyStateHeadingLevel.Provider value={level === 2 ? 3 : 4}>{children}</EmptyStateHeadingLevel.Provider>
        </VStack>
      )}
    </VStack>
  );
}
