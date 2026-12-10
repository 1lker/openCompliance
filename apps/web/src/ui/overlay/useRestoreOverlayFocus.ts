import { useCallback, useEffect, useRef, type RefObject } from "react";
import { isDialogElementOpen, watchDialogClose } from "./OverlayPresence";
import { DIALOG_CLOSING_ATTR } from "./useDialogExitTransition";

const TRANSIENT_OPENER_SELECTOR =
  'dialog[aria-modal="true"], [role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';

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
  const focusWasInsideOwnDialogRef = useRef(false);
  const openerRef = useRef<HTMLElement | null>(null);
  const fallbackRefLatest = useRef(fallbackRef);
  fallbackRefLatest.current = fallbackRef;
  const ownDialogRefLatest = useRef(ownDialogRef);
  ownDialogRefLatest.current = ownDialogRef;

  // Capture synchronously during render before child <Dialog>/<Drawer>/<AlertDialog> layout
  // effects move focus inside the overlay. Never mutate wasOpenRef during render; reject
  // elements inside a modal <dialog> or transient menu/listbox. If the overlay reopens while a
  // previous close transition was still pending, replace the stale opener with the new trigger.
  if (isOpen && !wasOpenRef.current && typeof document !== "undefined") {
    if (pendingRestoreRef.current) {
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
    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    const focusWasInsideOwnDialog = focusWasInsideOwnDialogRef.current;
    openerRef.current = null;
    focusWasInsideOwnDialogRef.current = false;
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
    const focusIsOrphaned =
      !active
      || active === document.body
      || active === document.documentElement
      || !active.isConnected
      || Boolean(ownDialog?.contains(active));
    // When a kept-mounted drawer reopens mid-exit, Astryx's internal trigger ref still points at the
    // earlier trigger and focuses it synchronously on close; override that stale trigger with our
    // latest captured opener when focus was inside this dialog as it began closing.
    if (!focusIsOrphaned && !(focusWasInsideOwnDialog && opener?.isConnected && active !== opener)) return;
    if (opener?.isConnected) {
      opener.focus({ preventScroll: true });
      return;
    }
    const fallback = fallbackRefLatest.current?.current;
    if (fallback?.isConnected) {
      fallback.focus({ preventScroll: true });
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
      focusWasInsideOwnDialogRef.current = false;
      return;
    }
    if (!wasOpen) return;

    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    focusWasInsideOwnDialogRef.current = Boolean(
      ownDialog && typeof document !== "undefined" && ownDialog.contains(document.activeElement),
    );
    if (ownDialog instanceof HTMLDialogElement && isDialogElementOpen(ownDialog)) {
      pendingRestoreRef.current = true;
      return watchDialogClose(ownDialog, () => {
        queueMicrotask(restore);
      });
    }

    queueMicrotask(restore);
  }, [isOpen, restore]);
}
