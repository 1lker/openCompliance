import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Children, Fragment, isValidElement, useLayoutEffect, useRef, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { Actions } from "../layout/Actions";
import { OriginScope } from "../layout/OriginScope";
import { NavigationRoot } from "../layout/TextHelpers";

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

export type OverlayFooterActionsProps =
  | {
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
    };

/**
 * Shared overlay footer action row for `FormDrawer`, `FormDialog`, `ReasonDialog`, `InfoDialog`,
 * `InfoDrawer`, and `PeekPanel`.
 *
 * - From 640 px up: end-aligned horizontal row (`[Cancel, secondary, Primary]`).
 * - Below 640 px: full-width stacked actions in DOM and Tab order matching `ConfirmDialog`
 *   (`AlertDialog`): primary or destructive action on top, secondary actions below it, Cancel last.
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
  const keyedChildren = isChildrenMode ? orderFooterNodes(props.children, narrow) : null;
  const hasPrimary = !isChildrenMode && collectKeyedActionNodes(props.primaryAction).length > 0;
  const keepCancelBeforeCompactMenu =
    !isChildrenMode && narrow && !hasPrimary && Boolean(props.cancelAction) && isCompactOnlyNode(props.secondaryActions);
  const structuredPrimaryFirst = !isChildrenMode && narrow && !keepCancelBeforeCompactMenu;

  const orderSignature = keyedChildren
    ? `children:${keyedChildren.map((item) => item.key).join("\0")}`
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
    <Actions ref={rowRef} align="end" stretchBelow="narrow">
      {keyedChildren ? (
        keyedChildren.map((item) => (
          <Fragment key={item.key}>{item.node}</Fragment>
        ))
      ) : structuredPrimaryFirst ? [
        <Fragment key="primary">{props.primaryAction}</Fragment>,
        <Fragment key="secondary">{props.secondaryActions}</Fragment>,
        <Fragment key="cancel">{props.cancelAction}</Fragment>,
      ] : [
        <Fragment key="cancel">{props.cancelAction}</Fragment>,
        <Fragment key="secondary">{props.secondaryActions}</Fragment>,
        <Fragment key="primary">{props.primaryAction}</Fragment>,
      ]}
    </Actions>
  );
}
