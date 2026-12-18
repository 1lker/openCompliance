import { useEffect, useRef, type RefObject } from "react";
import { ACTIVE_MODAL_SELECTOR, hasOpenMenuOrListbox } from "./OverlayPresence";

/**
 * Anything a press there does on its own: a link, a control, a row that opens the next record behind the peek, or
 * another layer (a dialog, a popover, a menu). A press on one of them keeps the panel open.
 */
const PRESSABLE_SELECTOR = [
  "a[href]", "button", "input", "select", "textarea", "label", "summary", "details",
  '[role="button"]', '[role="link"]', '[role="row"]', '[role="gridcell"]', '[role="option"]', '[role="menuitem"]',
  '[role="menuitemcheckbox"]', '[role="menuitemradio"]', '[role="tab"]', '[role="checkbox"]', '[role="radio"]',
  '[role="switch"]', '[role="slider"]', '[role="combobox"]', '[role="separator"]', "tr",
  '[contenteditable=""]', '[contenteditable="true"]', '[tabindex]:not([tabindex="-1"])',
  "dialog", "[popover]", '[role="menu"]', '[role="listbox"]', '[role="tooltip"]',
].join(", ");

/**
 * A light-dismiss popover open on the page (a filter or date picker): the press closes it, as Astryx's own backdrop
 * rule says (`useBackdropPress`), not the panel. The toast host and other `manual` layers stay open on their own.
 */
function hasOpenPopoverBeside(panel: HTMLElement): boolean {
  for (const element of document.querySelectorAll('[popover="auto"], [popover=""]')) {
    if (element.contains(panel) || panel.contains(element)) continue;
    try {
      if (element.matches(":popover-open")) return true;
    } catch {
      return false;
    }
  }
  return false;
}

function isQuietPageSpot(target: EventTarget | null, panel: HTMLElement): target is Element {
  if (!(target instanceof Element) || panel.contains(target)) return false;
  if (target.closest(PRESSABLE_SELECTOR)) return false;
  // A row or card that opens on a click of its own shows the hand pointer there.
  return window.getComputedStyle(target).cursor !== "pointer";
}

/**
 * Closes a non-modal side panel (a peek or an info drawer) when the member presses a quiet spot of the page beside
 * it, as a press on the dim beside a form drawer cancels it. A press on anything that acts on its own (a link, a
 * control, another row, a menu or dialog) keeps the panel open, and so does a press that ends a text selection or a
 * drag. `isEnabled` is false while the panel covers the page (narrow widths, the Settings pane) or is busy.
 */
export function useCloseOnOutsidePress(
  isEnabled: boolean,
  panelRef: RefObject<HTMLElement | null>,
  onClose: () => void,
): void {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!isEnabled) return;
    let pressStart: { x: number; y: number } | null = null;

    const handlePointerDown = (event: PointerEvent) => {
      pressStart = null;
      const panel = panelRef.current;
      if (!panel || event.button !== 0 || !event.isPrimary) return;
      if (!isQuietPageSpot(event.target, panel)) return;
      if (document.querySelector(ACTIVE_MODAL_SELECTOR) || hasOpenMenuOrListbox() || hasOpenPopoverBeside(panel)) return;
      pressStart = { x: event.clientX, y: event.clientY };
    };

    const handleClick = (event: MouseEvent) => {
      const start = pressStart;
      pressStart = null;
      const panel = panelRef.current;
      if (!start || !panel || event.defaultPrevented) return;
      if (Math.abs(event.clientX - start.x) > 4 || Math.abs(event.clientY - start.y) > 4) return;
      if (!isQuietPageSpot(event.target, panel)) return;
      const selection = window.getSelection();
      if (selection && !selection.isCollapsed) return;
      onCloseRef.current();
    };

    document.addEventListener("pointerdown", handlePointerDown, true);
    document.addEventListener("click", handleClick);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown, true);
      document.removeEventListener("click", handleClick);
    };
  }, [isEnabled, panelRef]);
}
