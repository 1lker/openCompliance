import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Children, Fragment, isValidElement, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { Actions } from "../layout/Actions";
import { NavigationRoot } from "../layout/TextHelpers";

type ActionInspection = {
  variant?: unknown;
  type?: unknown;
  isButton: boolean;
  isLink: boolean;
  isMenu: boolean;
};

function flattenActionNodes(node: ReactNode): ReactNode[] {
  const result: ReactNode[] = [];
  Children.forEach(node, (child) => {
    if (child === null || child === undefined || typeof child === "boolean") return;
    if (isValidElement<{ children?: ReactNode }>(child)) {
      if (child.type === Fragment || child.type === Actions) {
        result.push(...flattenActionNodes(child.props.children));
        return;
      }
    }
    result.push(child);
  });
  return result;
}

function inspectActionElement(node: ReactNode): ActionInspection {
  if (!isValidElement(node)) {
    return { isButton: false, isLink: false, isMenu: false };
  }
  const props = node.props as Record<string, unknown>;
  if (node.type === NavigationRoot) {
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
  const items = flattenActionNodes(node);
  return items.length > 0 && items.every((item) => inspectActionElement(item).isMenu);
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

function orderStackedFooterNodes(children: ReactNode): ReactNode {
  const items = flattenActionNodes(children);
  if (items.length <= 1) return children;

  const inspected = items.map((node, originalIndex) => ({
    node,
    originalIndex,
    info: inspectActionElement(node),
  }));

  // Preserve `[one button] + [MoreMenu]` order so a single button and compact overflow trigger stay
  // side-by-side with the button leading and the menu on the trailing edge.
  if (items.length === 2) {
    const menuCount = inspected.filter(({ info }) => info.isMenu).length;
    if (menuCount === 1) {
      const buttonEntry = inspected.find(({ info }) => !info.isMenu)!;
      const menuEntry = inspected.find(({ info }) => info.isMenu)!;
      return [
        <Fragment key={buttonEntry.originalIndex}>{buttonEntry.node}</Fragment>,
        <Fragment key={menuEntry.originalIndex}>{menuEntry.node}</Fragment>,
      ];
    }
  }

  const hasExplicitPrimary = inspected.some(({ info }) =>
    info.variant === "primary" || info.variant === "destructive" || info.type === "submit",
  );

  const ranked = inspected
    .map((entry, index) => ({
      ...entry,
      tier: footerNodeTier(entry.node, index === inspected.length - 1, hasExplicitPrimary),
    }))
    .sort((a, b) => a.tier - b.tier || a.originalIndex - b.originalIndex);

  return ranked.map(({ node, originalIndex }) => (
    <Fragment key={originalIndex}>{node}</Fragment>
  ));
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
 */
export function OverlayFooterActions(props: OverlayFooterActionsProps) {
  const narrow = useIsNarrow();

  if ("children" in props && props.children !== undefined) {
    return (
      <Actions align="end" stretchBelow="narrow">
        {narrow ? orderStackedFooterNodes(props.children) : props.children}
      </Actions>
    );
  }

  const { cancelAction, secondaryActions, primaryAction } = props;
  const hasPrimary = flattenActionNodes(primaryAction).length > 0;
  const keepCancelBeforeCompactMenu = narrow && !hasPrimary && Boolean(cancelAction) && isCompactOnlyNode(secondaryActions);

  return (
    <Actions align="end" stretchBelow="narrow">
      {narrow ? (
        keepCancelBeforeCompactMenu ? (
          <>
            {cancelAction}
            {secondaryActions}
          </>
        ) : (
          <>
            {primaryAction}
            {secondaryActions}
            {cancelAction}
          </>
        )
      ) : (
        <>
          {cancelAction}
          {secondaryActions}
          {primaryAction}
        </>
      )}
    </Actions>
  );
}
