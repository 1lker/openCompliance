import type { MouseEvent } from "react";

/**
 * Interactive elements and popup/menu/dialog roles whose clicks must never bubble into
 * whole-row activation on `RegisterTable` or `ListRow`.
 */
export const INTERACTIVE_ROW_TARGET = [
  "a[href]",
  "button",
  "input",
  "label",
  "select",
  "textarea",
  "summary",
  '[role="button"]',
  '[role="link"]',
  '[role="checkbox"]',
  '[role="radio"]',
  '[role="menuitem"]',
  '[role="menuitemcheckbox"]',
  '[role="menuitemradio"]',
  '[role="option"]',
  '[role="listbox"]',
  '[role="menu"]',
  '[role="combobox"]',
  '[role="switch"]',
  '[role="tab"]',
  '[role="dialog"]',
  '[role="alertdialog"]',
  '[contenteditable="true"]',
  '[contenteditable=""]',
].join(", ");

const delegatingRows = new WeakSet<HTMLElement>();

/** True while a synthetic delegated `.click()` is bubbling back through `row`. */
export function isSyntheticRowDelegation(row: HTMLElement): boolean {
  return delegatingRows.has(row);
}

/** True when the user has an active non-empty text selection in the document. */
export function hasActiveTextSelection(): boolean {
  if (typeof window === "undefined") return false;
  const selection = window.getSelection();
  return Boolean(selection && selection.type === "Range" && selection.toString().length > 0);
}

function isSafeLinkHref(anchor: HTMLAnchorElement): boolean {
  if (!anchor.getAttribute("href")) return false;
  return anchor.protocol === "http:" || anchor.protocol === "https:";
}

/**
 * Delegates a click on non-interactive whitespace of `row` to `target` (the row's primary link or
 * button trigger):
 * - Ignores clicks from portals outside `row` (`!row.contains(rawTarget)`).
 * - Ignores clicks on nested interactive controls, menus, listboxes, or dialogs.
 * - Ignores clicks while text is selected.
 * - Handles `Cmd/Ctrl+Click` (new tab) and `Shift+Click` (new window) on safe anchor targets via
 *   `window.open` inside the trusted click event so browsers actually open the target instead of
 *   ignoring an untrusted synthetic `MouseEvent`.
 * - Tracks synthetic re-entry on `row` so outer row `onClick` handlers are never invoked twice.
 */
export function activateRowTarget(
  event: MouseEvent<HTMLElement>,
  row: HTMLElement,
  target: HTMLElement,
): void {
  if (event.defaultPrevented || event.button !== 0) return;
  if (hasActiveTextSelection()) return;

  const rawTarget = event.target;
  if (!(rawTarget instanceof Node) || !row.contains(rawTarget)) return;

  const elementTarget = rawTarget instanceof Element ? rawTarget : rawTarget.parentElement;
  const interactiveMatch = elementTarget?.closest(INTERACTIVE_ROW_TARGET);
  if (interactiveMatch && interactiveMatch !== row && row.contains(interactiveMatch)) return;

  if (event.metaKey || event.ctrlKey || event.shiftKey) {
    if (target instanceof HTMLAnchorElement && isSafeLinkHref(target)) {
      event.preventDefault();
      const features = event.shiftKey && !event.metaKey && !event.ctrlKey
        ? "noopener,popup"
        : "noopener";
      window.open(target.href, "_blank", features);
    }
    return;
  }

  if (event.altKey) return;

  delegatingRows.add(row);
  try {
    target.click();
  } finally {
    delegatingRows.delete(row);
  }
}
