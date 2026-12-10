import { useCallback, useEffect, useRef, type RefObject } from "react";
import { isDialogElementOpen, watchDialogClose } from "./OverlayPresence";
import { DIALOG_CLOSING_ATTR } from "./useDialogExitTransition";

const TRANSIENT_OPENER_SELECTOR =
  'dialog[aria-modal="true"], [role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';

function isElementVisible(element: HTMLElement): boolean {
  const rect = element.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) return true;
  if (rect.top < 0 || rect.bottom > window.innerHeight || rect.left < 0 || rect.right > window.innerWidth) {
    return false;
  }
  let parent = element.parentElement;
  while (parent) {
    const style = getComputedStyle(parent);
    const clipsY = /(auto|scroll|hidden|clip)/.test(style.overflowY);
    const clipsX = /(auto|scroll|hidden|clip)/.test(style.overflowX);
    if (clipsY || clipsX) {
      const bounds = parent.getBoundingClientRect();
      if (clipsY && (rect.top < bounds.top || rect.bottom > bounds.bottom)) return false;
      if (clipsX && (rect.left < bounds.left || rect.right > bounds.right)) return false;
    }
    parent = parent.parentElement;
  }
  return true;
}

function focusRestoredTarget(target: HTMLElement): void {
  target.focus({ preventScroll: true });
  if (!isElementVisible(target)) {
    target.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

/**
 * Captures the opening control synchronously before a dialog or drawer moves focus, and restores
 * focus cleanly once the overlay finishes closing or unmounts. Waits for the closing `<dialog>` to
 * exit modal/top-layer state before restoring focus so the background opener is no longer inert.
 * Guards against React 18 StrictMode double mounts, transient menu/popover triggers, and open modal
 * dialogs (such as nested confirmation alerts or chained dialogs).
 */
export function useRestoreOverlayFocus(
  isOpen: boolean,
  fallbackRef?: RefObject<HTMLElement | null>,
  ownDialogRef?: RefObject<HTMLElement | null>,
): void {
  const mountedRef = useRef(false);
  const wasOpenRef = useRef(false);
  const pendingRestoreRef = useRef(false);
  const staleOpenerRef = useRef<HTMLElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const fallbackRefLatest = useRef(fallbackRef);
  fallbackRefLatest.current = fallbackRef;
  const ownDialogRefLatest = useRef(ownDialogRef);
  ownDialogRefLatest.current = ownDialogRef;

  // Capture synchronously during render before child <Dialog>/<Drawer>/<AlertDialog> layout
  // effects move focus inside the overlay. Never mutate wasOpenRef during render; reject
  // elements inside a modal <dialog> or transient menu/listbox. If the overlay reopens while a
  // previous close transition was still pending, remember the earlier opener that Astryx's
  // internal trigger ref is still stuck on and replace openerRef with the new trigger.
  if (isOpen && !wasOpenRef.current && typeof document !== "undefined") {
    if (pendingRestoreRef.current) {
      staleOpenerRef.current ??= openerRef.current;
      openerRef.current = null;
    }
    if (openerRef.current === null) {
      const active = document.activeElement;
      if (
        active instanceof HTMLElement
        && active !== document.body
        && active !== document.documentElement
        && !active.closest(TRANSIENT_OPENER_SELECTOR)
      ) {
        openerRef.current = active;
      }
    }
  }

  const restore = useCallback(() => {
    if (mountedRef.current && wasOpenRef.current) return;
    pendingRestoreRef.current = false;
    const opener = openerRef.current;
    const staleOpener = staleOpenerRef.current;
    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    openerRef.current = null;
    staleOpenerRef.current = null;
    if (typeof document === "undefined") return;
    // Never steal focus when another active modal dialog (e.g. FormDrawer's nested "Discard changes?"
    // AlertDialog or a chained modal dialog) is open.
    const activeModals = document.querySelectorAll<HTMLDialogElement>(
      `dialog[aria-modal="true"][open]:not([${DIALOG_CLOSING_ATTR}="true"]):not([data-oc-drawer-closing="true"])`,
    );
    for (const modal of activeModals) {
      if (modal !== ownDialog) return;
    }
    const active = document.activeElement;
    if (opener?.isConnected && active === opener) {
      if (!isElementVisible(opener)) {
        opener.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
      return;
    }
    const focusIsOrphaned =
      !active
      || active === document.body
      || active === document.documentElement
      || !active.isConnected
      || Boolean(ownDialog?.contains(active));
    // When a kept-mounted drawer reopens mid-exit, Astryx's internal trigger ref stays stuck on
    // the earlier trigger (`staleOpener`) and focuses it synchronously on close; override only that
    // exact stale trigger so programmatic caller focus (e.g. a section heading) is never stolen.
    const focusIsStaleAstryxTrigger =
      staleOpener !== null && active === staleOpener && staleOpener !== opener;
    if (!focusIsOrphaned && !focusIsStaleAstryxTrigger) return;
    if (opener?.isConnected) {
      focusRestoredTarget(opener);
      return;
    }
    const fallback = fallbackRefLatest.current?.current;
    if (fallback?.isConnected) {
      focusRestoredTarget(fallback);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (wasOpenRef.current || pendingRestoreRef.current) {
        queueMicrotask(() => {
          if (!mountedRef.current) restore();
        });
      }
    };
  }, [restore]);

  useEffect(() => {
    const wasOpen = wasOpenRef.current;
    wasOpenRef.current = isOpen;
    if (isOpen) {
      pendingRestoreRef.current = false;
      return;
    }
    if (!wasOpen) return;

    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    if (ownDialog instanceof HTMLDialogElement && isDialogElementOpen(ownDialog)) {
      pendingRestoreRef.current = true;
      return watchDialogClose(ownDialog, () => {
        queueMicrotask(restore);
      });
    }

    queueMicrotask(restore);
  }, [isOpen, restore]);
}
