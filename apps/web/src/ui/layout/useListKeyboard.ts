import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { hasOpenMenuOrListbox } from "../overlay/OverlayPresence";
import { hasActiveTextSelection } from "./rowClick";

const ROW = ".oc-rows > li, .oc-register-table table > tbody > tr";
const DIALOG = 'dialog[open], dialog.oc-panel, [role="dialog"], [role="alertdialog"]';
const FIELD = 'input, textarea, select, [contenteditable], [role="textbox"], [role="searchbox"], [role="combobox"], [role="slider"], [role="spinbutton"], [role="switch"], [role="checkbox"], [role="radio"], [role="tab"], [role="menu"], [role="listbox"]';

function visible(element: HTMLElement) {
  return !element.closest('[hidden], [inert], [aria-hidden="true"]') && element.checkVisibility({ visibilityProperty: true });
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
  const key = event.key.toLowerCase();
  const down = key === "j" || key === "arrowdown";
  const up = key === "k" || key === "arrowup";
  if (!down && !up && key !== "enter" && key !== "x" && key !== "escape") return;
  const target = event.target;
  if (!(target instanceof HTMLElement) || target.closest(FIELD) || hasActiveTextSelection()) return;
  if (target.closest("dialog, [role=dialog], [role=alertdialog]")) return;
  if (hasOpenMenuOrListbox() || Array.from(document.querySelectorAll<HTMLElement>(DIALOG)).some(visible)) return;

  const current = target.closest<HTMLElement>(ROW);
  if (down || up) {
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
  if (key === "escape") {
    event.preventDefault();
    const scope = current.closest('main, [role="main"]') ?? document;
    const clear = scope.querySelectorAll<HTMLElement>("[data-oc-clear-selection]");
    if (clear.length === 1) clear[0]?.click();
    target.blur();
  } else if (key === "x") {
    const checkbox = current.querySelector<HTMLInputElement>(
      ':scope > :is(.oc-selection-cell, .oc-list-row-select) input[type="checkbox"]:enabled',
    );
    if (!checkbox) return;
    event.preventDefault();
    checkbox.click();
  } else if (target === current) {
    // Leave Enter on nested controls alone. ListRow and RegisterTable already delegate row clicks.
    event.preventDefault();
    const trigger = current.querySelector<HTMLElement>(":scope > [data-astryx-focus-owner]");
    (trigger ?? current).click();
  }
}

// Multiple groups share a single listener, including during mount and unmount.
let lists = 0;
export function useListKeyboard() {
  const { t } = useTranslation("controls-frameworks");
  useEffect(() => {
    if (++lists === 1) window.addEventListener("keydown", handleListKey);
    return () => {
      if (--lists === 0) window.removeEventListener("keydown", handleListKey);
    };
  }, []);
  const hint = t("listKeyboardHint");
  return { title: hint, "aria-description": hint };
}
