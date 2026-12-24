import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { DropdownMenuItemData } from "@astryxdesign/core/DropdownMenu";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Children, cloneElement, Fragment, isValidElement, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { Actions, type ActionsProps } from "../layout/Actions";
import { OriginScope } from "../layout/OriginScope";
import { NavigationRoot } from "../layout/TextHelpers";
import { translate as commonText } from "../../i18n/common";

type ActionInspection = {
  variant?: unknown;
  type?: unknown;
  isButton: boolean;
  isLink: boolean;
  isMenu: boolean;
};

type KeyedActionNode = {
  key: string;
  node: ReactNode;
  originalIndex: number;
};

function collectKeyedActionNodes(
  node: ReactNode,
  prefix = "",
  result: KeyedActionNode[] = [],
  usedKeys = new Set<string>(),
): KeyedActionNode[] {
  Children.forEach(node, (child, slotIndex) => {
    const baseKey = isValidElement(child) && child.key !== null
      ? `${prefix}k:${String(child.key)}`
      : `${prefix}i:${slotIndex}`;
    if (child === null || child === undefined || typeof child === "boolean") return;
    if (isValidElement<{ children?: ReactNode }>(child)) {
      if (child.type === Fragment || child.type === Actions) {
        collectKeyedActionNodes(child.props.children, `${baseKey}/`, result, usedKeys);
        return;
      }
    }
    let key = baseKey;
    let suffix = 1;
    while (usedKeys.has(key)) {
      key = `${baseKey}#${suffix}`;
      suffix += 1;
    }
    usedKeys.add(key);
    result.push({
      key,
      node: child,
      originalIndex: result.length,
    });
  });
  return result;
}

function inspectActionElement(node: ReactNode): ActionInspection {
  if (!isValidElement(node)) {
    return { isButton: false, isLink: false, isMenu: false };
  }
  const props = node.props as Record<string, unknown>;
  if (node.type === NavigationRoot || node.type === OriginScope) {
    return inspectActionElement(props.children as ReactNode);
  }
  const isMenu = node.type === MoreMenu || Array.isArray(props.items);
  const isLink = node.type === Link;
  const isButton = node.type === Button;
  return {
    variant: props.variant,
    type: props.type,
    isButton,
    isLink,
    isMenu,
  };
}

function isCompactOnlyNode(node: ReactNode): boolean {
  const items = collectKeyedActionNodes(node);
  return items.length > 0 && items.every(({ node: item }) => inspectActionElement(item).isMenu);
}

function footerNodeTier(node: ReactNode, isLastInRow: boolean, hasExplicitPrimary: boolean): number {
  const info = inspectActionElement(node);
  if (info.variant === "primary" || info.variant === "destructive" || info.type === "submit") {
    return 0;
  }
  if (info.variant === "ghost") {
    return 3;
  }
  if (info.variant === "secondary" || info.isMenu) {
    return 1;
  }
  if (info.isLink) {
    return 2;
  }
  // Astryx Button defaults to variant="primary" when omitted; custom action wrappers placed last in
  // a desktop footer (such as StatementExportAction) likewise represent the primary action.
  if (info.isButton || (!hasExplicitPrimary && isLastInRow)) {
    return 0;
  }
  return 1;
}

function orderFooterNodes(children: ReactNode, narrow: boolean): KeyedActionNode[] {
  const items = collectKeyedActionNodes(children);
  if (!narrow || items.length <= 1) return items;

  const inspected = items.map((item) => ({
    ...item,
    info: inspectActionElement(item.node),
  }));

  // Preserve `[one button] + [MoreMenu]` order so a single button and compact overflow trigger stay
  // side-by-side with the button leading and the menu on the trailing edge.
  if (items.length === 2) {
    const menuCount = inspected.filter(({ info }) => info.isMenu).length;
    if (menuCount === 1) {
      const buttonEntry = inspected.find(({ info }) => !info.isMenu)!;
      const menuEntry = inspected.find(({ info }) => info.isMenu)!;
      return [buttonEntry, menuEntry];
    }
  }

  const hasExplicitPrimary = inspected.some(({ info }) =>
    info.variant === "primary" || info.variant === "destructive" || info.type === "submit",
  );

  return inspected
    .map((entry, index) => ({
      ...entry,
      tier: footerNodeTier(entry.node, index === inspected.length - 1, hasExplicitPrimary),
    }))
    .sort((a, b) => a.tier - b.tier || a.originalIndex - b.originalIndex);
}

/**
 * The More menu row for a footer `Button`, or `null` when the node is anything else: a `Link`, a menu,
 * a custom action component, or a button whose wrapper adds behaviour (`NavigationRoot`, or an
 * `OriginScope` with an origin) stays a visible control. An `OriginScope` without an origin renders
 * its child as it is, so that child folds.
 */
function foldedMenuItem(node: ReactNode): DropdownMenuItemData | null {
  if (!isValidElement(node)) return null;
  const props = node.props as Record<string, unknown>;
  if (node.type === OriginScope && !props.origin) return foldedMenuItem(props.children as ReactNode);
  if (node.type !== Button || typeof props.label !== "string") return null;
  return {
    label: props.label,
    href: typeof props.href === "string" ? props.href : undefined,
    isDisabled: props.isDisabled === true,
    onClick: props.onClick as DropdownMenuItemData["onClick"],
  };
}

/**
 * Below 640 px a peek footer with three or more actions keeps its lead action (the primary, after
 * `orderFooterNodes`) and folds the other plain buttons into one More menu, so the footer is one row
 * instead of a stack of full-width buttons. Returns `null` when nothing folds, or when the footer
 * already holds its own menu.
 */
function foldFooterNodes(ordered: KeyedActionNode[]): { kept: KeyedActionNode[]; folded: DropdownMenuItemData[] } | null {
  if (ordered.length < 3) return null;
  if (ordered.some((item) => inspectActionElement(item.node).isMenu)) return null;
  const [lead, ...rest] = ordered;
  const kept: KeyedActionNode[] = [lead!];
  const folded: DropdownMenuItemData[] = [];
  for (const item of rest) {
    const menuItem = foldedMenuItem(item.node);
    if (menuItem) folded.push({ ...menuItem, id: item.key });
    else kept.push(item);
  }
  return folded.length > 0 ? { kept, folded } : null;
}

/**
 * A footer's `Cancel`, `Back` and other text buttons are the outlined secondary button (actions spec; shadcn's dialog
 * and sheet footers, Vercel's and Stripe's modals), whatever variant the overlay passed: a quiet (ghost) `Cancel` or
 * `Back` beside the filled primary read as a stray word, not as a way out. Icon-only buttons stay as they are.
 */
function outlinedFooterButtons(node: ReactNode): ReactNode {
  if (isValidElement<{ children?: ReactNode }>(node) && node.type === Fragment) {
    return Children.map(node.props.children, outlinedFooterButtons);
  }
  if (isValidElement<ButtonProps>(node) && node.type === Button && node.props.variant === "ghost" && !node.props.isIconOnly) {
    return cloneElement(node, { variant: "secondary" });
  }
  return node;
}

/** Whether the row's last button fell onto a line below its first. */
function wrapsOntoTwoLines(row: HTMLElement): boolean {
  const boxes = Array.from(row.children, (child) => child.getBoundingClientRect()).filter((box) => box.height > 0);
  return boxes.length > 1 && boxes[boxes.length - 1]!.top >= boxes[0]!.bottom;
}

const FOOTER_MORE_KEY = "oc-footer-more";
/** Without `moreLabel`; a peek names its footer menu after its record (`Other actions for <title>`). */
const footerMoreLabel = (): string => commonText("dialog.otherActions");

export type OverlayFooterActionsProps =
  | {
      /** Preserve reading order at natural widths (true) or share the row on phones ("share") or at all widths ("always"). */
      inlinePair?: boolean | "share" | "always";
      cancelAction?: ReactNode;
      secondaryActions?: ReactNode;
      primaryAction?: ReactNode;
      children?: never;
    }
  | {
      cancelAction?: never;
      secondaryActions?: never;
      primaryAction?: never;
      children: ReactNode;
      /**
       * Peek footers below 640 px: two actions stay on one row as from 640 px up; with three or more, the
       * lead action stays and the other buttons fold into a More menu.
       */
      foldBelowNarrow?: boolean;
      /**
       * Accessible name of the More menu the footer folds into, naming what its actions act on (a peek passes
       * `Other actions for <title>`, apart from its header's record menu).
       */
      moreLabel?: string;
    };

/** Whether a footer holds exactly two buttons and nothing else, such as a status line or a More menu. */
function isPairOfButtons(children: ReactNode): boolean {
  const nodes = collectKeyedActionNodes(children);
  return nodes.length === 2 && nodes.every(({ node }) => isValidElement(node) && node.type === Button);
}

/**
 * Shared overlay footer action row for `FormDrawer`, `FormDialog`, `ReasonDialog`, `InfoDialog`,
 * `InfoDrawer`, and `PeekPanel`.
 *
 * - From 640 px up: end-aligned horizontal row (`[Cancel, secondary, Primary]`); `Cancel`, `Back` and any other
 *   text button are the outlined secondary button (`outlinedFooterButtons`).
 * - Below 640 px: Cancel and Submit, or the only two buttons of a read-only panel, share the available row in reading
 *   order. Larger stacks
 *   put the primary first, secondary actions below it, Cancel last. A destructive action paired with
 *   Cancel stays in desktop order at its natural width; where the two do not fit on one line, each takes the full width.
 *   With `foldBelowNarrow` (peek footers), two actions keep the row from 640 px up instead, and three or
 *   more keep the primary and fold the other buttons into a More menu.
 * - Uses one keyed array structure at every width so crossing 640 px never unmounts stateful
 *   footer actions or swaps button DOM nodes between actions, and restores focus if DOM reordering
 *   blurs a focused footer control.
 */
export function OverlayFooterActions(props: OverlayFooterActionsProps) {
  const narrow = useIsNarrow();
  const rowRef = useRef<HTMLElement | null>(null);
  const committedOrderRef = useRef<string | null>(null);
  const focusBeforeReorderRef = useRef<HTMLElement | null>(null);

  const isChildrenMode = "children" in props && props.children !== undefined;
  const peekFooterBelowNarrow = isChildrenMode && narrow && "foldBelowNarrow" in props && props.foldBelowNarrow === true;
  const primary = !isChildrenMode ? inspectActionElement(props.primaryAction) : undefined;
  const destructivePair = !isChildrenMode && Boolean(props.cancelAction) && !props.secondaryActions
    && primary?.variant === "destructive";
  // Standard forms share the row by default. Preserve explicit overrides and confirmation layouts.
  const inlinePair = !isChildrenMode && !props.secondaryActions && (
    ("inlinePair" in props ? props.inlinePair : undefined) ?? (props.cancelAction && primary?.type === "submit" && !destructivePair ? "share" : false)
  );
  const isButtonPair = isChildrenMode && narrow && !peekFooterBelowNarrow && isPairOfButtons(props.children);
  const rowBelowNarrow = (peekFooterBelowNarrow && collectKeyedActionNodes(props.children).length === 2) || isButtonPair
    || (narrow && (destructivePair || inlinePair));
  // Peek children are flattened below, so carry the requested layout onto the actual row.
  const requestedShare = isChildrenMode
    ? isButtonPair || (peekFooterBelowNarrow && rowBelowNarrow && isValidElement<ActionsProps>(props.children)
      && props.children.type === Actions && props.children.props.sharePair)
    : Boolean(props.cancelAction && props.primaryAction) && (inlinePair === "always" ? "always" : inlinePair === "share");
  // The window width at which a pair of natural widths wrapped. It then takes the shared layout, whose wrapped buttons
  // fill their lines; a wider window tries the natural widths again.
  const [wrappedAt, setWrappedAt] = useState<number | null>(null);
  const measuresPair = Boolean(rowBelowNarrow) && !requestedShare;
  const sharePair = measuresPair ? wrappedAt !== null : requestedShare;
  const orderedChildren = isChildrenMode ? orderFooterNodes(props.children, narrow && !rowBelowNarrow) : null;
  const fold = orderedChildren && peekFooterBelowNarrow ? foldFooterNodes(orderedChildren) : null;
  const keyedChildren = fold ? fold.kept : orderedChildren;
  const hasPrimary = !isChildrenMode && collectKeyedActionNodes(props.primaryAction).length > 0;
  const keepCancelBeforeCompactMenu =
    !isChildrenMode && narrow && !hasPrimary && Boolean(props.cancelAction) && isCompactOnlyNode(props.secondaryActions);
  const structuredPrimaryFirst = !isChildrenMode && narrow && !rowBelowNarrow && !keepCancelBeforeCompactMenu;

  const orderSignature = keyedChildren
    ? `children:${keyedChildren.map((item) => item.key).join("\0")}${fold ? `\0${FOOTER_MORE_KEY}` : ""}`
    : `structured:${structuredPrimaryFirst ? "primary-first" : "cancel-first"}`;

  // Capture any focused footer control before React commits a DOM reorder so we can restore focus
  // synchronously in `useLayoutEffect` if moving the node via `insertBefore` blurs it.
  if (committedOrderRef.current !== null && committedOrderRef.current !== orderSignature) {
    const row = rowRef.current;
    const active = typeof document !== "undefined" ? document.activeElement : null;
    focusBeforeReorderRef.current =
      row && active instanceof HTMLElement && row.contains(active) ? active : null;
  } else {
    focusBeforeReorderRef.current = null;
  }

  useLayoutEffect(() => {
    const row = rowRef.current;
    if (!row || !measuresPair) return;
    const measure = () => {
      const width = document.documentElement.clientWidth;
      if (wrappedAt !== null) {
        if (width > wrappedAt) setWrappedAt(null);
      } else if (wrapsOntoTwoLines(row)) {
        setWrappedAt(width);
      }
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(row);
    window.addEventListener("resize", measure);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [measuresPair, wrappedAt]);

  useLayoutEffect(() => {
    const previousOrder = committedOrderRef.current;
    committedOrderRef.current = orderSignature;
    const toRestore = focusBeforeReorderRef.current;
    focusBeforeReorderRef.current = null;

    if (previousOrder === null || previousOrder === orderSignature || !toRestore) return;
    const row = rowRef.current;
    if (!row || !toRestore.isConnected || !row.contains(toRestore)) return;
    if (document.activeElement === toRestore) return;
    const active = document.activeElement;
    const dialog = row.closest("dialog");
    const focusWasLost =
      !active
      || active === document.body
      || active === document.documentElement
      || active === dialog;
    if (focusWasLost) {
      toRestore.focus({ preventScroll: true });
    }
  }, [orderSignature]);

  return (
    <Actions ref={rowRef} align="end" sharePair={sharePair} stretchBelow={rowBelowNarrow ? undefined : "narrow"}>
      {keyedChildren ? [
        ...keyedChildren.map((item) => (
          <Fragment key={item.key}>{item.node}</Fragment>
        )),
        fold ? (
          <Fragment key={FOOTER_MORE_KEY}>
            <MoreMenu label={("moreLabel" in props && props.moreLabel) || footerMoreLabel()} alignment="end" placement="above" items={fold.folded} />
          </Fragment>
        ) : null,
      ] : structuredPrimaryFirst ? [
        <Fragment key="primary">{props.primaryAction}</Fragment>,
        <Fragment key="secondary">{outlinedFooterButtons(props.secondaryActions)}</Fragment>,
        <Fragment key="cancel">{outlinedFooterButtons(props.cancelAction)}</Fragment>,
      ] : [
        <Fragment key="cancel">{outlinedFooterButtons(props.cancelAction)}</Fragment>,
        <Fragment key="secondary">{outlinedFooterButtons(props.secondaryActions)}</Fragment>,
        <Fragment key="primary">{props.primaryAction}</Fragment>,
      ]}
    </Actions>
  );
}
