import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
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
  type MouseEvent,
  type ReactElement,
  type ReactNode,
  type Ref,
  type RefObject,
} from "react";
import { createPortal } from "react-dom";
import { useIsNarrow, useMediaQuery } from "./breakpoints";
import { Actions } from "./layout/Actions";
import { PageHelpButton, type PageHelp } from "./layout/PageHelp";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";

export type PageHeaderProps = {
  title: string;
  /** The connector or framework the view is about; its mark sits before the title, level with the title's first line. */
  mark?: MarkRef;
  /** Status shown beside the title, such as a connector's connection health (DESIGN.md pattern 18). */
  status?: ReactNode;
  description?: string;
  /** The page's (i) help: a button beside the title opens a side panel with what the page is for and how to use it. */
  help?: PageHelp;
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
  /** `"section"` draws the `<h1>` at the section-heading step (D6), for a page hosted in a pane (the Settings dialog). */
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

/** The actions sit level with the first line of the title: a box as tall as that line, their own height centred in it. */
const FIRST_LINE = { blockSize: "calc(var(--text-heading-1-size) * var(--text-heading-1-leading))" } as CSSProperties;
/** The same for a title drawn at the section-heading step, whose first line is a label line. */
const SECTION_FIRST_LINE = { blockSize: "calc(var(--text-label-size) * var(--text-label-leading))" } as CSSProperties;

function useSmallHeaderControls(): boolean {
  const narrow = useIsNarrow();
  const touch = useMediaQuery(TOUCH_MEDIA_QUERY);
  return !narrow && !touch;
}

type ActionNode = { node: ReactNode; slot: "primary" | "secondary" | "actions" };
type ActionButton = ReactElement<ButtonProps>;
type HeaderMenu = ReactElement<MoreMenuProps>;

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

function isButton(node: ReactNode): node is ActionButton {
  return isValidElement(node) && node.type === Button;
}

function isHeaderMenu(node: ReactNode): node is HeaderMenu {
  return isValidElement(node) && (node.type === PageHeaderMenu || node.type === MoreMenu);
}

/**
 * A button the "..." can carry as an item: it runs a handler or opens a link, and needs nothing a menu row cannot
 * hold. A button with a tooltip, a description, its own accessible name or an id stays where the caller put it, so
 * its reason, name and anchor never change with the width.
 */
function isFoldable(button: ActionButton): boolean {
  const { label, children, onClick, clickAction, href, as, form, type, endContent, tooltip, id } = button.props;
  return (
    (onClick !== undefined || clickAction !== undefined || href !== undefined)
    && as === undefined
    && form === undefined
    && endContent === undefined
    && tooltip === undefined
    && id === undefined
    && button.props["aria-describedby"] === undefined
    && button.props["aria-label"] === undefined
    && (type === undefined || type === "button")
    && (typeof label === "string" || typeof children === "string")
  );
}

/**
 * The folded button's handler sees the "..." trigger as the event's `currentTarget`: the menu item unmounts as the
 * menu closes, and a handler that keeps `currentTarget` as the opener of a drawer needs an element that survives.
 */
function toMenuItem(button: ActionButton, trigger: RefObject<HTMLButtonElement | null>): DropdownMenuOption {
  const { label, children, onClick, clickAction, href, target, rel, isDisabled, isLoading, variant } = button.props;
  return {
    label: typeof children === "string" ? children : label,
    onClick: onClick || clickAction
      ? (event: MouseEvent) => {
        const opener = trigger.current ? Object.create(event, { currentTarget: { value: trigger.current } }) : event;
        if (onClick) onClick(opener as MouseEvent<HTMLButtonElement>);
        else void clickAction?.(opener as MouseEvent<HTMLButtonElement>);
      }
      : undefined,
    href,
    target: target === "_blank" || target === "_self" ? target : undefined,
    rel,
    isDisabled: Boolean(isDisabled || isLoading),
    variant: variant === "destructive" ? "destructive" : undefined,
  };
}

function menuItemCount(items: DropdownMenuOption[]): number {
  return items.filter((item) => !("type" in item && item.type === "divider")).length;
}

type ArrangedActions = {
  /** Anything the header cannot classify or fold, such as a button with an id: it stays where the caller put it, before the secondaries. */
  lead: ReactNode[];
  /** The visible secondary buttons: one beside a primary, and the caller's own when the page has no primary. */
  secondaries: ActionButton[];
  /** The one header "...": every menu the caller passed, plus the buttons that did not fit. */
  menu: HeaderMenu | undefined;
  /** What goes in the primary place, last: the page's one primary button. */
  primary: ReactNode[];
  /** Under 640 px, a lone primary button at its own width at the end of the title line. */
  titlePrimary: ActionButton | undefined;
};

/**
 * Sorts the caller's header actions into the shape page-header.md allows: one primary, at most one visible
 * secondary (the one nearest the primary), and one "..." holding everything else. Under 640 px the secondary
 * joins the "..." too, unless that would leave a "..." with a single item. A header with no primary keeps the
 * caller's buttons as they are.
 */
function arrangeActions(
  nodes: ActionNode[],
  narrow: boolean,
  title: string,
  trigger: RefObject<HTMLButtonElement | null>,
): ArrangedActions {
  const primaryButton = nodes.find(({ node }) => isButton(node) && node.props.variant === "primary")?.node as ActionButton | undefined;
  const lead: ReactNode[] = [];
  const tail: ReactNode[] = [];
  const secondaries: ActionButton[] = [];
  const menus: HeaderMenu[] = [];
  for (const { node, slot } of nodes) {
    if (node === primaryButton) continue;
    if (isHeaderMenu(node)) menus.push(node);
    else if (isButton(node) && isFoldable(node)) secondaries.push(node);
    else if (slot === "primary") tail.push(node);
    else lead.push(node);
  }

  const menuItems = menus.flatMap((menu, index): DropdownMenuOption[] => (
    index === 0 ? menu.props.items : [{ type: "divider" }, ...menu.props.items]
  ));
  const hasPrimary = primaryButton !== undefined || tail.length > 0;
  const forcedIntoMenu = secondaries.filter((button) => button.props.variant === "primary");
  const choosable = secondaries.filter((button) => button.props.variant !== "primary");
  let visible: ActionButton[];
  if (!hasPrimary) {
    // Nothing is filled, so nothing competes: the caller's buttons stay, and the area can promote one to primary.
    visible = choosable;
  } else if (narrow) {
    visible = choosable.length === 1 && menuItems.length === 0 && forcedIntoMenu.length === 0 ? choosable : [];
  } else if (choosable.length === 1) {
    visible = choosable;
  } else if (choosable.length > 1 && choosable.length - 1 + forcedIntoMenu.length + menuItemCount(menuItems) >= 2) {
    visible = [choosable[choosable.length - 1]!];
  } else {
    visible = [];
  }
  const folded = [...choosable, ...forcedIntoMenu].filter((button) => !visible.includes(button)).map((button) => toMenuItem(button, trigger));

  const merged: DropdownMenuOption[] = folded.length > 0 && menuItems.length > 0
    ? [...folded, { type: "divider" }, ...menuItems]
    : [...folded, ...menuItems];
  const baseMenu = menus[0];
  const callerRef = baseMenu?.props.ref;
  const triggerRef = (node: HTMLButtonElement | null) => {
    trigger.current = node;
    if (typeof callerRef === "function") callerRef(node);
    else if (callerRef) callerRef.current = node;
  };
  const menu = merged.length === 0
    ? undefined
    : baseMenu
      ? cloneElement(baseMenu, { items: merged, ref: triggerRef })
      : <PageHeaderMenu key="header-menu" ref={triggerRef} label={`More actions for ${title}`} items={merged} />;

  const filled = (button: ActionButton) => (narrow ? cloneElement(button, { width: "100%" }) : button);
  // Under 640 px a lone primary joins the title line; with anything else left for the line below, it stays there.
  const besideTitle = narrow && primaryButton !== undefined && lead.length === 0 && visible.length === 0 && tail.length === 0;
  return {
    lead: lead.map((node) => (isButton(node) ? filled(node) : node)),
    secondaries: visible.map(filled),
    menu,
    primary: [...tail, ...(primaryButton && !besideTitle ? [filled(primaryButton)] : [])],
    titlePrimary: besideTitle ? primaryButton : undefined,
  };
}

/**
 * The one header every view opens with (page-header.md; LAYOUT-SPEC §1, §2, §3 and §6): the title at weight 500, and
 * on its row, at the right, one primary, at most one secondary and one "..." holding the rest.
 * From 640 px the row reads, left to right: title, secondary, "...", primary, all level with the title.
 * Below 640 px the title, the "..." and a lone primary share the first line, and the actions wrap under a title that
 * does not leave them room; a primary with other buttons has the line under the title with them, full width.
 */
export function PageHeader({
  title,
  mark,
  status,
  description,
  help,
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
      className="oc-header-heading"
    >
      {title}
    </Text>
  ) : (
    <Heading
      level={1}
      weight="medium"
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
      {help && <PageHelpButton title={title} help={help} />}
      {status}
    </HStack>
  );
  const descriptionLine = description
    ? <Text color="secondary" className="oc-header-description">{description}</Text>
    : null;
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
      {descriptionLine}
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

  return (
    <VStack as="header" gap={2} className="oc-page-header">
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

/**
 * A view's `MoreMenu` among its page header actions (LAYOUT-SPEC §3 and §5). The header gathers every
 * `PageHeaderMenu` a view passes into its one "...".
 */
export function PageHeaderMenu(props: MoreMenuProps) {
  return <span className="oc-action-fixed"><MoreMenu alignment="end" {...props} /></span>;
}
