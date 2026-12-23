import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import type { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Children, cloneElement, Fragment, isValidElement, type ComponentProps, type MouseEvent as ReactMouseEvent, type ReactNode, type Ref } from "react";
import { ROW } from "./layout/useListKeyboard";

/*
 * What the command menu offers for the record or page on screen. It holds no action of its own: it reads the controls
 * the open side panel, or else the page header, shows the member right now, and choosing one presses that same control.
 * So who may act, what is asked first and what is confirmed are always the button's own.
 */

type MenuRow = Exclude<DropdownMenuOption, { type: "divider" | "section" }>;

export type ScreenAction = {
  label: string;
  /** Words that find the action beside its label: the status a transition changes. */
  keywords?: readonly string[];
  icon: ComponentProps<typeof Icon>["icon"];
  isDestructive?: boolean;
  run: () => void;
};

export type ScreenActions = {
  /** The open record's title; absent on a page that is no record. */
  record?: string;
  actions: ScreenAction[];
  /** The create commands (`data-command-id`) already among the actions, so the menu does not list them twice. */
  createIds: ReadonlySet<string>;
};

export const NO_SCREEN_ACTIONS: ScreenActions = { actions: [], createIds: new Set() };

/** How long a create command waits for its register to load and show the create button. */
const CREATE_WAIT_MS = 15_000;

const PEEK = "dialog.oc-panel-read";
const PEEK_CONTROLS = [
  '.astryx-layout-header [aria-haspopup="menu"]',
  ".astryx-layout-footer :is(button, a[href])",
  ".oc-result-actions :is(button, a[href])",
  ".oc-owner-field",
].join(", ");
const PAGE_CONTROLS = ".oc-page-header :is(button, a[href]), .oc-empty-state [data-create-action=\"true\"]";
/** On a record's page, its result card and its owner join the header's buttons. */
const RECORD_CONTROLS = `${PAGE_CONTROLS}, main .oc-result-actions :is(button, a[href]), main .oc-owner-field`;

/** The rows of a closed menu are not in the page, so a menu leaves them here, by the button that opens it. */
const menuRows = new WeakMap<HTMLElement, { rows: readonly MenuRow[]; status?: string }>();

/**
 * Lets the command menu offer what a menu holds. Call it from the ref of the menu's trigger, on every render. A status
 * menu names itself in `status`: its rows rank as status changes, and typing that name finds them.
 */
export function shareMenu(trigger: HTMLElement | null, items: readonly DropdownMenuOption[], status?: string) {
  if (!trigger) return;
  menuRows.set(trigger, {
    status,
    rows: items.flatMap((item): readonly MenuRow[] => {
      if (!("type" in item)) return [item as MenuRow];
      return item.type === "section" ? item.items : [];
    }),
  });
}

/** A menu trigger's ref that also shares the menu's rows, then calls the caller's own ref. */
export function sharedMenuRef(items: readonly DropdownMenuOption[], ref?: Ref<HTMLButtonElement>) {
  return (trigger: HTMLButtonElement | null) => {
    shareMenu(trigger, items);
    if (typeof ref === "function") ref(trigger);
    else if (ref) ref.current = trigger;
  };
}

/** Shares every "..." (Astryx `MoreMenu`) that stands directly in `node`; anything else is returned as it is. */
export function shareMenus(node: ReactNode): ReactNode {
  if (isValidElement<MoreMenuProps>(node) && node.type === MoreMenu) {
    return cloneElement(node, { ref: sharedMenuRef(node.props.items, node.props.ref) });
  }
  if (isValidElement<{ children?: ReactNode }>(node) && node.type === Fragment) {
    return cloneElement(node, undefined, Children.map(node.props.children, shareMenus));
  }
  return node;
}

function isUsable(control: HTMLElement): boolean {
  return control.isConnected
    && !control.matches(':disabled, [aria-disabled="true"], [aria-busy="true"]')
    && !control.closest('[hidden], [inert], [aria-hidden="true"]')
    && control.checkVisibility({ visibilityProperty: true });
}

function press(control: HTMLElement) {
  if (!isUsable(control)) return;
  // The overlay the control opens hands focus back to it.
  control.focus();
  control.click();
}

/** Follows an in-app link as a click on it does: the shell's one document click listener takes it from there. */
export function followHref(href: string, scope: HTMLElement = document.body, target?: string) {
  const link = document.createElement("a");
  link.href = href;
  if (target) link.target = target;
  if (target === "_blank") link.rel = "noopener noreferrer";
  link.hidden = true;
  link.tabIndex = -1;
  link.setAttribute("aria-hidden", "true");
  scope.append(link);
  try {
    link.click();
  } finally {
    link.remove();
  }
}

/** Runs a menu's row as a plain click on it, with the menu's button as the opener of whatever the row opens. */
function runRow(row: MenuRow, trigger: HTMLElement) {
  if (!isUsable(trigger)) return;
  trigger.focus();
  let prevented = false;
  const event = {
    type: "click",
    currentTarget: trigger,
    target: trigger,
    button: 0,
    altKey: false,
    ctrlKey: false,
    metaKey: false,
    shiftKey: false,
    get defaultPrevented() { return prevented; },
    preventDefault() { prevented = true; },
    stopPropagation() {},
    isDefaultPrevented: () => prevented,
    isPropagationStopped: () => false,
    persist() {},
    nativeEvent: new MouseEvent("click"),
  };
  row.onClick?.(event as unknown as ReactMouseEvent);
  if (row.href && !prevented) followHref(row.href, undefined, row.target);
}

function controlLabel(control: HTMLElement): string {
  return (control.getAttribute("aria-label") ?? control.textContent).trim();
}

/** Primary first, then the visible buttons, the status, the owner, links and what the "..." holds, and last what ends or removes. */
type Placed = ScreenAction & { rank: number };

function readControl(control: HTMLElement, ownerLabel: string): Placed[] {
  if (control.matches(".oc-owner-field")) {
    // A register's rows change each record's owner; only the open record's own field belongs here.
    const trigger = control.closest(ROW) ? null : control.matches("[aria-haspopup]") ? control : control.querySelector<HTMLElement>("[aria-haspopup]");
    return trigger && isUsable(trigger)
      ? [{ label: ownerLabel, icon: "oc:factOwner", rank: 3, run: () => press(trigger) }]
      : [];
  }
  if (!isUsable(control)) return [];
  const menu = menuRows.get(control);
  if (menu) {
    return menu.rows.flatMap((row): Placed[] => typeof row.label !== "string" || row.isDisabled || row.items ? [] : [{
      label: row.label,
      keywords: menu.status ? [menu.status] : undefined,
      icon: typeof row.icon === "string" ? (row.icon as ScreenAction["icon"]) : menu.status ? "oc:statusOn" : row.href ? "oc:goTo" : "chevronRight",
      isDestructive: row.variant === "destructive",
      rank: row.variant === "destructive" ? 5 : menu.status ? 2 : 4,
      run: () => runRow(row, control),
    }]);
  }
  const label = controlLabel(control);
  if (!label || control.matches("[aria-haspopup]")) return [];
  // Opening the full record or copying its link changes nothing, so the status and the owner come before it.
  const isAside = control.matches("a[href], [data-command-icon]");
  return [{
    label,
    icon: (control.dataset.commandIcon as ScreenAction["icon"]) ?? (control.dataset.createAction === "true" ? "oc:add" : control.matches("a[href]") ? "oc:goTo" : "chevronRight"),
    isDestructive: control.dataset.variant === "destructive",
    rank: control.dataset.variant === "destructive" ? 5 : control.dataset.variant === "primary" ? 0 : isAside ? 4 : 1,
    run: () => press(control),
  }];
}

/** The actions of the open side panel, or else of the page. */
export function readScreenActions(ownerLabel: string): ScreenActions {
  const peek = Array.from(document.querySelectorAll<HTMLElement>(PEEK)).filter(isUsable).at(-1);
  const recordHeader = document.querySelector<HTMLElement>(".oc-page-header[data-record]");
  const scope = peek ?? document;
  const controls = Array.from(scope.querySelectorAll<HTMLElement>(peek ? PEEK_CONTROLS : recordHeader ? RECORD_CONTROLS : PAGE_CONTROLS));
  const seen = new Set<string>();
  const actions = controls
    .flatMap((control) => readControl(control, ownerLabel))
    .sort((a, b) => a.rank - b.rank)
    .filter(({ label }) => !seen.has(label) && seen.add(label));
  const title = (peek ?? recordHeader)?.querySelector<HTMLElement>(peek ? "h2" : "h1")?.textContent.trim();
  return {
    record: title || undefined,
    actions,
    createIds: new Set(controls.filter(isUsable).flatMap(({ dataset }) => dataset.commandId ?? [])),
  };
}

let stopWaiting: (() => void) | undefined;

/**
 * Creates a record from anywhere: `open` leads to its register, and once that shows its own create button
 * (`data-command-id`) the button is pressed. The next press or key of the member's own ends the wait, so a form never
 * opens over something else they began.
 */
export function createFrom(commandId: string, open: () => void) {
  stopWaiting?.();
  const pressWhenShown = () => {
    const button = Array.from(document.querySelectorAll<HTMLElement>(`[data-command-id="${commandId}"]`)).find(isUsable);
    if (!button) return false;
    stop();
    press(button);
    return true;
  };
  const observer = new MutationObserver(pressWhenShown);
  const timer = window.setTimeout(stop, CREATE_WAIT_MS);
  function stop() {
    observer.disconnect();
    window.clearTimeout(timer);
    window.removeEventListener("pointerdown", stop, true);
    window.removeEventListener("keydown", onKeyDown, true);
    stopWaiting = undefined;
  }
  // The Enter that chose the command may still be held down.
  const onKeyDown = (event: KeyboardEvent) => { if (!event.repeat) stop(); };
  stopWaiting = stop;
  if (pressWhenShown()) return;
  window.addEventListener("pointerdown", stop, true);
  window.addEventListener("keydown", onKeyDown, true);
  observer.observe(document.body, {
    subtree: true, childList: true, attributes: true, attributeFilter: ["disabled", "aria-disabled", "aria-busy", "hidden", "inert"],
  });
  open();
}
