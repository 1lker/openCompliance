import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  Children,
  Fragment,
  cloneElement,
  createContext,
  isValidElement,
  useContext,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
  type Ref,
} from "react";
import { createPortal } from "react-dom";
import { useIsNarrow, useMediaQuery } from "./breakpoints";
import { Actions } from "./layout/Actions";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import { arrangeActions, type ActionNode } from "./pageHeaderActions";
import "./ui.css";

export { PageHeaderMenu } from "./pageHeaderActions";

export type PageHeaderProps = {
  title: string;
  /** The connector or framework the view is about; its mark sits before the title, level with the title's first line. */
  mark?: MarkRef;
  /** Status shown beside the title, such as a connector's connection health (DESIGN.md pattern 18). */
  status?: ReactNode;
  /**
   * Not drawn: no page shows a description line under its title (product owner, 16 Dec 2026). Kept so callers compile;
   * the text stays available to the page's code and its tests, never on screen.
   */
  description?: string;
  /** Cross-area arrival back link shown above breadcrumbs when arriving from another area (IAN-601). */
  arrivalBack?: ReactNode;
  /** Breadcrumbs row shown above the title on record and connection pages (LAYOUT-SPEC §2, §3). */
  breadcrumbs?: ReactNode;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  /** Combined actions slot (alternative to primaryAction / secondaryActions). */
  actions?: ReactNode;
  /** Optional ID for the level-1 heading; when omitted inside `Page` or `PageWithHeader`, one is generated. */
  headingId?: string;
  /** A record view passes a ref so opening the record can move focus to its heading. */
  headingRef?: Ref<HTMLHeadingElement>;
  /** `"section"` draws the `<h1>` at the pane-title step (20 / 28 semibold, `ui.css`), for a page hosted in a pane (the Settings dialog). */
  titleSize?: "page" | "section";
};

type HeaderAreaRefs = {
  actions: Ref<HTMLDivElement>;
};

const TOUCH_MEDIA_QUERY = "(pointer: coarse)";

/**
 * Decision D1 (12 Dec 2026): header controls are `--size-element-sm` (28) at a fine pointer and 640 px and up; touch
 * and narrow screens keep `md`. Every Astryx control reads `--size-element-md`, so the header group points that token
 * at the `sm` one, and a button a view wraps in its own component is as high as the rest.
 */
const SMALL_CONTROLS = { "--size-element-md": "var(--size-element-sm)" } as CSSProperties;

/**
 * The actions sit level with the first line of the title: a box as tall as that line, their own height centred in it.
 * `ui.css` sets the page title's line (`--oc-page-title-leading`) on `.oc-page-header`.
 */
const FIRST_LINE = {
  blockSize: "var(--oc-page-title-leading, calc(var(--text-heading-1-size) * var(--text-heading-1-leading)))",
} as CSSProperties;
/** The same for a pane title (`titleSize="section"`), whose line `ui.css` sets as `--oc-pane-title-leading`. */
const SECTION_FIRST_LINE = {
  blockSize: "var(--oc-pane-title-leading, calc(var(--text-label-size) * var(--text-label-leading)))",
} as CSSProperties;

function useSmallHeaderControls(): boolean {
  const narrow = useIsNarrow();
  const touch = useMediaQuery(TOUCH_MEDIA_QUERY);
  return !narrow && !touch;
}

/** The header's action nodes in reading order; fragments and unlabelled `Actions` rows are opened up, `null` and `false` dropped. */
function collectActionNodes(node: ReactNode, slot: ActionNode["slot"], keyPrefix: string, into: ActionNode[]) {
  for (const child of Children.toArray(node)) {
    const key = `${keyPrefix}${isValidElement(child) ? String(child.key) : ""}`;
    if (
      isValidElement<{ children?: ReactNode; "aria-label"?: string }>(child)
      && (child.type === Fragment || (child.type === Actions && child.props["aria-label"] === undefined))
    ) {
      collectActionNodes(child.props.children, slot, `${key}/`, into);
    } else if (isValidElement(child)) {
      into.push({ node: cloneElement(child, { key }), slot });
    } else {
      into.push({ node: <Fragment key={key}>{child}</Fragment>, slot });
    }
  }
}

/**
 * The one header every view opens with (page-header.md; LAYOUT-SPEC §1, §2, §3 and §6): the page title (28 / 34
 * semibold, 24 / 30 below 640 px, `ui.css`; the same on every page type), and on its row, at the right, one primary, at
 * most one secondary and one "..." holding the rest.
 * From 640 px the row reads, left to right: title, secondary, "...", primary, all level with the title.
 * Below 640 px the title, the "..." and a lone primary share the first line, and the actions wrap under a title that
 * does not leave them room; a primary with other buttons has the line under the title with them, full width.
 */
export function PageHeader({
  title,
  mark,
  status,
  arrivalBack,
  breadcrumbs,
  primaryAction,
  secondaryActions,
  actions,
  headingId,
  headingRef,
  titleSize = "page",
  areaRefs,
}: PageHeaderProps & {
  /** The element screens fill through `PageHeaderActions`. */
  areaRefs?: HeaderAreaRefs;
}) {
  const narrow = useIsNarrow();
  const smallControls = useSmallHeaderControls();
  const heading = titleSize === "section" ? (
    <Text
      as="h1"
      type="label"
      display="block"
      id={headingId}
      ref={headingRef as Ref<HTMLElement> | undefined}
      tabIndex={headingRef ? -1 : undefined}
      className="oc-header-heading oc-header-heading-section"
    >
      {title}
    </Text>
  ) : (
    <Heading
      level={1}
      weight="semibold"
      id={headingId}
      ref={headingRef}
      tabIndex={headingRef ? -1 : undefined}
      className="oc-header-heading"
    >
      {title}
    </Heading>
  );
  const titleLine = titleSize === "section" ? SECTION_FIRST_LINE : FIRST_LINE;
  const markedTitle = mark ? <Mark {...mark} size="lg">{heading}</Mark> : heading;

  const nodes: ActionNode[] = [];
  collectActionNodes(primaryAction, "primary", "p", nodes);
  collectActionNodes(secondaryActions, "secondary", "s", nodes);
  collectActionNodes(actions, "actions", "a", nodes);
  const menuTrigger = useRef<HTMLButtonElement | null>(null);
  const arranged = arrangeActions(nodes, narrow, title, menuTrigger);
  // A narrow title line's touch targets hang over the line as everywhere (`ui.css`); the box grows only with a taller
  // control, a label that wraps onto more lines or large text, so it never spills over what follows.
  const firstLine = arranged.titlePrimary
    ? ({ minBlockSize: titleLine.blockSize, "--oc-header-title-line": titleLine.blockSize } as CSSProperties)
    : titleLine;
  const slot = areaRefs ? <div ref={areaRefs.actions} className="oc-portal-slot" /> : null;
  const hasActions = nodes.length > 0 || areaRefs !== undefined;

  const titleRow = (
    <HStack gap={2} vAlign="center" wrap="wrap" className="oc-header-title-row">
      {markedTitle}
      {status}
    </HStack>
  );
  const actionsBesideTitle = (
    <HStack
      gap={narrow ? 2 : 4}
      justify="between"
      vAlign="start"
      wrap={arranged.titlePrimary ? "wrap" : "nowrap"}
      className="oc-page-header-row"
      data-title-primary={arranged.titlePrimary ? "true" : undefined}
    >
      <StackItem size="fill" className="oc-header-title-slot">{titleRow}</StackItem>
      {hasActions && (
        <HStack vAlign="center" className="oc-header-actions" style={smallControls ? { ...firstLine, ...SMALL_CONTROLS } : firstLine}>
          <Actions align="end">
            {narrow ? null : arranged.lead}
            {narrow ? null : arranged.secondaries}
            {arranged.menu}
            {slot}
            {narrow ? arranged.titlePrimary : arranged.primary}
          </Actions>
        </HStack>
      )}
    </HStack>
  );
  const titleBlock = (
    <VStack gap={1} className="oc-header-title">
      {actionsBesideTitle}
    </VStack>
  );

  const row = narrow ? (
    <VStack gap={2} className="oc-page-header-row">
      {titleBlock}
      {(arranged.lead.length > 0 || arranged.secondaries.length > 0 || arranged.primary.length > 0) && (
        <HStack gap={2} vAlign="center" wrap="wrap">
          {arranged.lead.map((node, index) => (
            <StackItem key={`lead-${index}`} size="fill"><HStack gap={2} wrap="wrap">{node}</HStack></StackItem>
          ))}
          {arranged.secondaries.map((node, index) => <StackItem key={`secondary-${index}`} size="fill">{node}</StackItem>)}
          {arranged.primary.map((node, index) => <StackItem key={`primary-${index}`} size="fill">{node}</StackItem>)}
        </HStack>
      )}
    </VStack>
  ) : titleBlock;

  // The page's own header sits inside the main region, so it is not the app's banner landmark (axe
  // landmark-banner-is-top-level): role "none" keeps the element without a second, nested banner.
  return (
    <VStack as="header" role="none" gap={2} className="oc-page-header">
      {arrivalBack}
      {breadcrumbs}
      {row}
    </VStack>
  );
}

type HeaderAreas = {
  headingId: string | undefined;
  /** Caller-supplied `headingId` superseded by the shell's stable `headingId`, so children resolve to the live `<h1>`. */
  aliasedHeadingId?: string;
  actions: HTMLElement | null;
};

/** Undefined outside a `Page` or `PageWithHeader`; holds null areas inside one until its header has drawn them. */
const HeaderAreasContext = createContext<HeaderAreas | undefined>(undefined);
const noAreas: HeaderAreas = { headingId: undefined, actions: null };

export function useHeaderAreasController(
  providedHeadingId?: string,
  active = true,
  aliasedHeadingId?: string,
) {
  const generatedHeadingId = useId();
  const [actions, setActions] = useState<HTMLDivElement | null>(null);
  const headingId = active ? (providedHeadingId ?? generatedHeadingId) : undefined;
  const resolvedAlias = active && aliasedHeadingId && aliasedHeadingId !== headingId ? aliasedHeadingId : undefined;
  const areas = useMemo(
    () => (active ? { headingId, aliasedHeadingId: resolvedAlias, actions } : noAreas),
    [active, headingId, resolvedAlias, actions],
  );
  const areaRefs = useMemo<HeaderAreaRefs>(
    () => ({ actions: setActions }),
    [],
  );
  return { headingId, areas, areaRefs };
}

export { HeaderAreasContext };

/** The id of the `<h1>` rendered by the enclosing `Page` or `PageWithHeader`, for `aria-labelledby` (e.g. `NotSetUp`). */
export function usePageHeadingId(): string | undefined {
  return useContext(HeaderAreasContext)?.headingId;
}

/**
 * Resolves a `labelledBy` id inside a `Page`: when the enclosing `Page` kept the shell's stable
 * `<h1>` id in place of a screen-local `headingId`, returns the live `<h1>` id so `aria-labelledby`
 * stays bound to the rendered heading.
 */
export function useResolvedPageHeadingId(labelledBy?: string): string | undefined {
  const areas = useContext(HeaderAreasContext);
  if (!labelledBy) return undefined;
  if (areas?.headingId && areas.aliasedHeadingId === labelledBy) {
    return areas.headingId;
  }
  return labelledBy;
}

/** Draws a view's actions in the action area of its page header, wherever the screen renders it. */
export function PageHeaderActions({ children }: { children: ReactNode }) {
  const areas = useContext(HeaderAreasContext);
  if (!areas) return <>{children}</>;
  return areas.actions ? createPortal(children, areas.actions) : null;
}
