import { useEffect, useSyncExternalStore } from "react";
import { hasOpenMenuOrListbox } from "../overlay/OverlayPresence";
import { listShortcuts } from "../shortcuts";
import { hasActiveTextSelection, INTERACTIVE_ROW_TARGET } from "./rowClick";

/** A record's row in any list or register. */
export const ROW = ".oc-rows > li, .oc-decision-row, .oc-register-table table > tbody > tr";
const DIALOG = 'dialog[open], dialog.oc-panel, [role="dialog"], [role="alertdialog"]';
const KEY_OWNER = [
  "[contenteditable]", "[aria-haspopup]", "[aria-pressed]",
  ".oc-severity-grid", ".org-canvas", ".oc-outline",
  ...[
    "textbox", "searchbox", "slider", "spinbutton", "scrollbar", "tablist", "radiogroup",
    "toolbar", "menubar", "tree", "treeitem", "treegrid", "grid", "gridcell", "columnheader",
    "rowheader", "alertdialog", "menu", "listbox", "option", "combobox",
  ].map((role) => `[role="${role}"]`),
].join(", ");

const pageControls = {
  create: '.oc-page-header [data-create-action="true"], .oc-empty-state [data-create-action="true"]',
  filter: '[data-oc-filter-slot="filter"] [aria-haspopup="listbox"], .oc-filter-overflow-trigger',
  search: '.oc-filter-bar input[type="search"], [data-oc-list-search] input',
};

function visible(element: HTMLElement) {
  return !element.closest('[hidden], [inert], [aria-hidden="true"]') && element.checkVisibility({ visibilityProperty: true });
}

/**
 * Gives a focus that went away with the control that held it to the list's filters: a control over the list that its own
 * press removes. Not to the search, which opens the keyboard on a phone. A focus that is somewhere else stays there.
 */
export function focusListFilters() {
  if (document.activeElement && document.activeElement !== document.body) return;
  Array.from(document.querySelectorAll<HTMLElement>(pageControls.filter)).find(visible)?.focus();
}

function moveTo(row: HTMLElement) {
  // Actual focus follows the cursor without adding a tab stop to every row.
  if (!row.hasAttribute("tabindex")) {
    row.tabIndex = -1;
    row.addEventListener("blur", () => row.removeAttribute("tabindex"), { once: true });
  }
  row.focus({ preventScroll: true });
  row.scrollIntoView({ block: "nearest", inline: "nearest" });
}

function handleListKey(event: KeyboardEvent) {
  if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const shortcut = listShortcuts.find(({ keys }) => keys.some((key) => key.toLowerCase() === event.key.toLowerCase()));
  if (!shortcut) return;
  const { action } = shortcut;
  const target = event.target;
  if (!(target instanceof HTMLElement) || target.isContentEditable || hasActiveTextSelection()) return;
  if (target.closest("dialog") || document.documentElement.hasAttribute("data-oc-peek-open")) return;
  if (hasOpenMenuOrListbox() || Array.from(document.querySelectorAll<HTMLElement>(DIALOG)).some(visible)) return;

  if (action === "create" || action === "filter" || action === "search") {
    if (event.repeat || target.closest(
      'input, textarea, select, [role="textbox"], [role="searchbox"], [role="combobox"], [contenteditable]',
    )) return;
    const control = Array.from(document.querySelectorAll<HTMLElement>(pageControls[action]))
      .find((element) => visible(element) && !element.matches(':disabled, [aria-disabled="true"]'));
    if (!control) return;
    event.preventDefault();
    control.focus();
    if (action !== "search") control.click();
    return;
  }

  if (target.closest(KEY_OWNER)) return;
  const current = target.closest<HTMLElement>(ROW);
  // A dismissed peek restores focus to the row title. Let navigation resume there,
  // while Enter still follows the link natively.
  const title = current && target.matches(".oc-list-row-title a[href], .oc-list-row-trigger, .oc-decision-title a[href]");
  if (!title && target.closest(INTERACTIVE_ROW_TARGET)) return;
  const down = action === "next";
  if (down || action === "previous") {
    // Even an unrecognised focusable widget owns its arrow keys.
    const page = target === document.body || target.matches('main, [role="main"]');
    if (event.key.startsWith("Arrow") && !page && !title && target !== current) return;
    // Groups render separate lists. Walk their visible rows in document order.
    const rows = Array.from(document.querySelectorAll<HTMLElement>(ROW)).filter(visible);
    if (!rows.length) return;
    const index = current ? rows.indexOf(current) : -1;
    const next = index < 0 ? (down ? 0 : rows.length - 1) : index + (down ? 1 : -1);
    event.preventDefault();
    if (rows[next]) moveTo(rows[next]);
    return;
  }

  if (!current || event.repeat) return;
  if (action === "clear") {
    event.preventDefault();
    const scope = current.closest('main, [role="main"]') ?? document;
    const clear = scope.querySelectorAll<HTMLElement>("[data-oc-clear-selection]");
    if (clear.length === 1) clear[0]?.click();
    target.blur();
  } else if (action === "select") {
    const checkbox = current.querySelector<HTMLInputElement>(
      ':scope > :is(.oc-selection-cell, .oc-list-row-select, .oc-decision-mark) input[type="checkbox"]:enabled',
    );
    if (!checkbox) return;
    event.preventDefault();
    checkbox.click();
  } else if (action === "peek" && title) {
    event.preventDefault();
    target.click();
  } else if (target === current) {
    // Leave Enter on nested controls alone. ListRow and RegisterTable already delegate row clicks.
    event.preventDefault();
    // A decision row opens from its name, or shows its details where the name is no link.
    const trigger = current.querySelector<HTMLElement>(
      ":scope > :is([data-astryx-focus-owner], .oc-decision-toggle), .oc-decision-title a[href]",
    );
    (trigger ?? current).click();
  }
}

// Multiple groups share a single listener, including during mount and unmount.
let lists = 0;
const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useHasKeyboardList() {
  return useSyncExternalStore(subscribe, () => lists > 0, () => false);
}

export function useListKeyboard() {
  useEffect(() => {
    if (++lists === 1) {
      window.addEventListener("keydown", handleListKey);
      listeners.forEach((notify) => notify());
    }
    return () => {
      if (--lists === 0) {
        window.removeEventListener("keydown", handleListKey);
        listeners.forEach((notify) => notify());
      }
    };
  }, []);
}
