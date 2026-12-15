import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { cloneElement, isValidElement, type MouseEvent, type ReactElement, type ReactNode, type RefObject } from "react";

/*
 * How a page header sorts the actions a view passes (page-header.md), apart from `PageHeader` so a test can check
 * every arrangement without drawing a page.
 */

export type ActionNode = { node: ReactNode; slot: "primary" | "secondary" | "actions" };
export type ActionButton = ReactElement<ButtonProps>;
export type HeaderMenu = ReactElement<MoreMenuProps>;

export function isButton(node: ReactNode): node is ActionButton {
  return isValidElement(node) && node.type === Button;
}

export function isHeaderMenu(node: ReactNode): node is HeaderMenu {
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

export type ArrangedActions = {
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
export function arrangeActions(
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
 * A view's `MoreMenu` among its page header actions (LAYOUT-SPEC §3 and §5). The header gathers every
 * `PageHeaderMenu` a view passes into its one "...".
 */
export function PageHeaderMenu(props: MoreMenuProps) {
  return <span className="oc-action-fixed"><MoreMenu alignment="end" {...props} /></span>;
}
