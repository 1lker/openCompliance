import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Children, cloneElement, isValidElement, type MouseEvent, type ReactElement, type ReactNode, type RefObject } from "react";
import { i18n } from "../i18n";
import { RecordStatusSelect } from "./status/RecordStatusSelect";
import "./icons";

const t = i18n.getFixedT(null, "shell-home");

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
function isFoldable(button: ActionButton, isRecord = false): boolean {
  const { label, children, onClick, clickAction, href, as, form, type, endContent, tooltip, id } = button.props;
  // A disabled export can carry its explanation as the menu item's description.
  const explained = isRecord && button.props.isDisabled && typeof tooltip === "string";
  return (
    (explained || onClick !== undefined || clickAction !== undefined || href !== undefined)
    && as === undefined
    && form === undefined
    && endContent === undefined
    && (explained || tooltip === undefined)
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
    description: typeof button.props.tooltip === "string" ? button.props.tooltip : undefined,
    href,
    target: target === "_blank" || target === "_self" ? target : undefined,
    rel,
    isDisabled: Boolean(isDisabled || isLoading),
    variant: variant === "destructive" ? "destructive" : undefined,
  };
}

/** A label that creates a record: `New control`, `Add risk`, `Create token`. */
const CREATE_LABEL = /^(New|Add|Create)\s/;
/**
 * Create buttons whose verb is the record's own (an incident is recorded, a rule defined): named one by one, so a
 * step that starts with the same verb (`Record review`) never takes the plus by accident.
 */
const CREATE_LABELS: ReadonlySet<string> = new Set(["Record incident", "Record exercise", "Define custom rule"]);

/**
 * The header's primary, with the create icon before its label when it creates a record and names no icon of its own
 * (actions spec, "Icon placement"): shadcn's, Vercel's and Linear's create buttons lead with a plus, which tells a
 * create from a step (`Export statement`, `Run again`) at a glance. Other buttons carry no icon.
 */
function withCreateIcon(button: ActionButton): ActionButton {
  const { label, children, icon, isIconOnly } = button.props;
  const text = typeof children === "string" ? children : label;
  // A translated create action can name its intent without depending on the language's word order.
  const creates = button.props["data-create-action"] === "true";
  const addIcon = creates || CREATE_LABEL.test(text) || CREATE_LABELS.has(text);
  // Mark translated actions too, without changing their existing icon.
  if (isIconOnly || !(addIcon || /^Yeni | (ekle|oluştur)$|^(Olay kaydet|Tatbikat kaydet|Özel kural tanımla)$/.test(text))) return button;
  return cloneElement(button, {
    "data-create-action": "true",
    ...(addIcon && icon === undefined ? { icon: <Icon icon="oc:add" /> } : {}),
  });
}

function menuItemCount(items: DropdownMenuOption[]): number {
  return items.filter((item) => !("type" in item && item.type === "divider")).length;
}

export type ArrangedActions = {
  /** An editable lifecycle value belongs beside the record title, like a read-only status. */
  statusSelect?: ReactNode;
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
  isRecord = false,
): ArrangedActions {
  const primaryButton = nodes.find(({ node }) => isButton(node) && node.props.variant === "primary")?.node as ActionButton | undefined;
  let statusSelect: ReactNode;
  const lead: ReactNode[] = [];
  const tail: ReactNode[] = [];
  const secondaries: ActionButton[] = [];
  const menus: HeaderMenu[] = [];
  for (const { node, slot } of nodes) {
    if (node === primaryButton) continue;
    if (isHeaderMenu(node)) menus.push(node);
    else if (isRecord && isValidElement(node) && node.type === RecordStatusSelect) statusSelect = node;
    else if (!(isRecord && slot === "primary") && isButton(node) && isFoldable(node, isRecord)) secondaries.push(node);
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
  if (isRecord) {
    // Copy link owns the visible secondary position at every width.
    visible = [];
  } else if (!hasPrimary) {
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
  // The header's "..." is outlined like the secondary beside it (a plain `MoreMenu` a view passes takes it too), so the
  // header's actions read as one group of controls; a row's or a region's "..." stays a quiet ghost button.
  const menu = merged.length === 0
    ? undefined
    : baseMenu
      ? cloneElement(baseMenu, { items: merged, ref: triggerRef, variant: baseMenu.props.variant ?? "secondary" })
      : <PageHeaderMenu key="header-menu" ref={triggerRef} label={t("shell.moreActionsFor", { title })} items={merged} />;

  const filled = (button: ActionButton) => (narrow ? cloneElement(button, { width: "100%" }) : button);
  const shownPrimary = primaryButton === undefined ? undefined : withCreateIcon(primaryButton);
  // Under 640 px a lone primary joins the title line; with anything else left for the line below, it stays there.
  const besideTitle = narrow && shownPrimary !== undefined && lead.length === 0 && visible.length === 0 && tail.length === 0;
  return {
    statusSelect,
    lead: lead.map((node) => (isButton(node) ? filled(node) : node)),
    secondaries: visible.map(filled),
    menu,
    primary: [...tail, ...(shownPrimary && !besideTitle ? [filled(shownPrimary)] : [])],
    titlePrimary: besideTitle ? shownPrimary : undefined,
  };
}

/**
 * Under 640 px, the actions a view draws through `PageHeaderActions` follow the header's own narrow rule: beside a
 * "..." every button the menu can carry joins it, so the title line holds the "..." and the page's primary and never
 * runs past the screen. With no menu among them, or a button the menu cannot carry, the caller's nodes stay as they are.
 */
export function foldIntoMenu(children: ReactNode, trigger: RefObject<HTMLButtonElement | null>): ReactNode {
  const nodes = Children.toArray(children);
  const menu = nodes.find(isHeaderMenu);
  const buttons = nodes.filter((node): node is ActionButton => isButton(node) && isFoldable(node));
  if (!menu || buttons.length === 0) return children;
  const callerRef = menu.props.ref;
  const triggerRef = (node: HTMLButtonElement | null) => {
    trigger.current = node;
    if (typeof callerRef === "function") callerRef(node);
    else if (callerRef) callerRef.current = node;
  };
  const items: DropdownMenuOption[] = [
    ...buttons.map((button) => toMenuItem(button, trigger)),
    { type: "divider" },
    ...menu.props.items,
  ];
  return nodes
    .filter((node) => !buttons.includes(node as ActionButton))
    .map((node) => (node === menu ? cloneElement(menu, { items, ref: triggerRef }) : node));
}

/**
 * A view's `MoreMenu` among its page header actions (LAYOUT-SPEC §3 and §5). The header gathers every
 * `PageHeaderMenu` a view passes into its one "...", an outlined square as tall as the buttons beside it (actions spec).
 */
export function PageHeaderMenu(props: MoreMenuProps) {
  return <span className="oc-action-fixed"><MoreMenu alignment="end" variant="secondary" {...props} /></span>;
}
