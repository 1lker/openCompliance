import { useCallback, useEffect, useRef, type RefObject } from "react";

const TRANSIENT_OPENER_SELECTOR =
  'dialog, [popover], [role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';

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
 * focus cleanly when the overlay closes or unmounts. Guards against React 18 StrictMode double
 * mounts, transient menu/popover triggers, and open modal dialogs (such as nested confirmation
 * alerts or chained dialogs).
 */
export function useRestoreOverlayFocus(
  isOpen: boolean,
  fallbackRef?: RefObject<HTMLElement | null>,
  ownDialogRef?: RefObject<HTMLElement | null>,
): void {
  const mountedRef = useRef(false);
  const wasOpenRef = useRef(false);
  const openerRef = useRef<HTMLElement | null>(null);
  const fallbackRefLatest = useRef(fallbackRef);
  fallbackRefLatest.current = fallbackRef;
  const ownDialogRefLatest = useRef(ownDialogRef);
  ownDialogRefLatest.current = ownDialogRef;

  // Capture synchronously during render before child <Dialog>/<Drawer>/<AlertDialog> layout
  // effects move focus inside the overlay. Never mutate wasOpenRef during render; reject
  // elements inside any <dialog> or transient menu/popover/listbox.
  if (isOpen && !wasOpenRef.current && openerRef.current === null && typeof document !== "undefined") {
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

  const restore = useCallback(() => {
    if (mountedRef.current && wasOpenRef.current) return;
    const opener = openerRef.current;
    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    openerRef.current = null;
    if (typeof document === "undefined") return;

    const finishRestore = () => {
      if (mountedRef.current && wasOpenRef.current) return;
      // Never steal focus when another modal dialog (e.g. FormDrawer's nested "Discard changes?"
      // AlertDialog or a chained modal dialog) is open.
      const otherModalOpen = Array.from(document.querySelectorAll('dialog[aria-modal="true"][open]')).some(
        (dialog) => dialog !== ownDialog,
      );
      if (otherModalOpen) return;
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
      if (!focusIsOrphaned) return;
      if (opener?.isConnected) {
        focusRestoredTarget(opener);
        return;
      }
      const fallback = fallbackRefLatest.current?.current;
      if (fallback?.isConnected) {
        focusRestoredTarget(fallback);
      }
    };

    if (ownDialog instanceof HTMLDialogElement && ownDialog.isConnected && ownDialog.open) {
      let settled = false;
      const onClosed = () => {
        if (settled) return;
        settled = true;
        ownDialog.removeEventListener("close", onClosed);
        queueMicrotask(finishRestore);
      };
      ownDialog.addEventListener("close", onClosed, { once: true });
      window.requestAnimationFrame(() => {
        if (!ownDialog.isConnected || !ownDialog.open) onClosed();
      });
      return;
    }

    finishRestore();
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (wasOpenRef.current) {
        queueMicrotask(() => {
          if (!mountedRef.current) restore();
        });
      }
    };
  }, [restore]);

  useEffect(() => {
    if (!isOpen && wasOpenRef.current) {
      queueMicrotask(restore);
    }
    wasOpenRef.current = isOpen;
  }, [isOpen, restore]);
}
