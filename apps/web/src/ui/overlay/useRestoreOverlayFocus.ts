import { useCallback, useEffect, useLayoutEffect, useRef, type RefObject } from "react";
import {
  ACTIVE_MODAL_SELECTOR,
  DRAWER_CLOSING_ATTR,
  isDialogElementOpen,
  watchDialogClose,
} from "./OverlayPresence";
import { DIALOG_CLOSING_ATTR } from "./useDialogExitTransition";

const TRANSIENT_OPENER_SELECTOR =
  `dialog[${DIALOG_CLOSING_ATTR}="true"], dialog[${DRAWER_CLOSING_ATTR}="true"], [role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]`;

const PARENT_MODAL_FALLBACK_SELECTOR =
  "h1, h2, h3, [role='heading'], button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex='-1'])";

function isOpenerReachable(element: HTMLElement | null | undefined): element is HTMLElement {
  if (!element || !element.isConnected) return false;
  if (element.closest(`[inert], [${DIALOG_CLOSING_ATTR}="true"], [${DRAWER_CLOSING_ATTR}="true"]`)) {
    return false;
  }
  const dialog = element.closest<HTMLDialogElement>("dialog");
  return !dialog || isDialogElementOpen(dialog);
}

const MAIN_CONTAINER_SELECTOR = 'main, [role="main"]';
const REGION_ACTION_SELECTOR = "button:not(:disabled), a[href]";
const FILTER_CONTROL_SELECTOR =
  '.oc-filter-bar input:not(:disabled):not([type="hidden"]), .oc-filter-bar select:not(:disabled), .oc-filter-bar textarea:not(:disabled), .oc-filter-bar [role="combobox"], .oc-filter-bar button:not(:disabled)';

export function isElementVisible(element: HTMLElement): boolean {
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

export function focusRestoredTarget(target: HTMLElement): void {
  target.focus({ preventScroll: true });
  if (!isElementVisible(target)) {
    target.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

export function findMainContainer(): HTMLElement | null {
  if (typeof document === "undefined") return null;
  return document.querySelector<HTMLElement>(MAIN_CONTAINER_SELECTOR);
}

export function isUsableFallbackTarget(element: HTMLElement | null): element is HTMLElement {
  if (!element || !element.isConnected) return false;
  if (element.closest('dialog, [inert], [hidden], [aria-hidden="true"]')) return false;
  return true;
}

export function findRegionActionTarget(container: HTMLElement | null): HTMLElement | null {
  if (!isUsableFallbackTarget(container)) return null;
  for (const candidate of container.querySelectorAll<HTMLElement>(REGION_ACTION_SELECTOR)) {
    if (!isUsableFallbackTarget(candidate)) continue;
    if (candidate.closest(".oc-filter-bar, .oc-view-tabs, .oc-region-header")) continue;
    return candidate;
  }
  return null;
}

export function findFilterControlTarget(container: HTMLElement | null): HTMLElement | null {
  if (!isUsableFallbackTarget(container)) return null;
  for (const candidate of container.querySelectorAll<HTMLElement>(FILTER_CONTROL_SELECTOR)) {
    if (isUsableFallbackTarget(candidate)) return candidate;
  }
  return null;
}

/**
 * Finds the best on-page fallback target inside `main` when no register row or table remains:
 * an empty-state/region action, then a filter/search control, then the page's `<h1>`.
 */
export function findPageFallbackTarget(
  main: HTMLElement | null = findMainContainer(),
): HTMLElement | null {
  if (!main) return null;
  const pageRegions = main.querySelector<HTMLElement>(".oc-page-regions");
  const pageAction = findRegionActionTarget(pageRegions);
  if (pageAction) return pageAction;
  const mainFilter = findFilterControlTarget(main);
  if (mainFilter) return mainFilter;
  const heading = main.querySelector<HTMLElement>("h1");
  return isUsableFallbackTarget(heading) ? heading : null;
}

/** For a control that its own action removes: the next Tab goes on from the page's title. The page does not scroll. */
export function focusPageTitle(): void {
  const heading = findMainContainer()?.querySelector<HTMLElement>("h1") ?? null;
  if (!isUsableFallbackTarget(heading)) return;
  if (!heading.hasAttribute("tabindex")) heading.tabIndex = -1;
  heading.focus({ preventScroll: true });
}

export function focusFallbackTarget(target: HTMLElement): void {
  if (target.tabIndex < 0 && !target.hasAttribute("tabindex")) {
    target.tabIndex = -1;
  }
  focusRestoredTarget(target);
}

/**
 * The page's control that opened the overlay on screen. An overlay opened from inside another one keeps it, so that
 * focus finds the way back to the page's own control once the overlay in between has closed.
 */
let pageOpener: HTMLElement | null = null;

/**
 * Hands the page's control that opened a preview on to the form that took the preview's place. A preview that has
 * already handed its control on calls this once more without one, which changes nothing.
 */
export function keepPageOpener(opener: HTMLElement | null): void {
  if (opener) pageOpener = opener.isConnected && !opener.closest("dialog") ? opener : null;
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
  const openerModalRef = useRef<HTMLDialogElement | null>(null);
  const fallbackRefLatest = useRef(fallbackRef);
  fallbackRefLatest.current = fallbackRef;
  const ownDialogRefLatest = useRef(ownDialogRef);
  ownDialogRefLatest.current = ownDialogRef;

  // Capture synchronously during render before child <Dialog>/<Drawer>/<AlertDialog> layout
  // effects move focus inside the overlay. Never mutate wasOpenRef during render; reject
  // elements inside this overlay, closing dialogs/drawers, or transient menus/listboxes, while
  // allowing openers inside a still-open parent modal (e.g. a confirmation over a FormDrawer).
  // If the overlay reopens while a previous close transition was still pending, remember the
  // earlier opener that Astryx's internal trigger ref is still stuck on and replace openerRef.
  if (isOpen && !wasOpenRef.current && typeof document !== "undefined") {
    if (pendingRestoreRef.current) {
      staleOpenerRef.current ??= openerRef.current;
      openerRef.current = null;
      openerModalRef.current = null;
    }
    if (openerRef.current === null) {
      const active = document.activeElement;
      if (!active?.closest("dialog")) pageOpener = null;
      const ownDialog = ownDialogRefLatest.current?.current ?? null;
      if (
        active instanceof HTMLElement
        && active !== document.body
        && active !== document.documentElement
        && !ownDialog?.contains(active)
        && !active.closest(TRANSIENT_OPENER_SELECTOR)
      ) {
        openerRef.current = active;
        openerModalRef.current = active.closest<HTMLDialogElement>('dialog[aria-modal="true"]');
        if (!active.closest("dialog")) pageOpener = active;
      }
    }
  }

  const restore = useCallback(() => {
    if (mountedRef.current && wasOpenRef.current) return;
    pendingRestoreRef.current = false;
    const opener = openerRef.current;
    const openerModal = openerModalRef.current;
    const staleOpener = staleOpenerRef.current;
    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    openerRef.current = null;
    openerModalRef.current = null;
    staleOpenerRef.current = null;
    if (typeof document === "undefined") return;

    const otherActiveModals = Array.from(
      document.querySelectorAll<HTMLDialogElement>(ACTIVE_MODAL_SELECTOR),
    ).filter((modal) => modal !== ownDialog);
    const active = document.activeElement;

    if (otherActiveModals.length > 0) {
      // If this overlay was opened from inside a parent modal that is still open (e.g. an
      // AlertDialog over a FormDrawer), recover orphaned focus back into that parent modal;
      // otherwise another unrelated modal (such as a chained FormDrawer) owns focus.
      if (openerModal === null || !otherActiveModals.includes(openerModal)) {
        return;
      }
      if (isOpenerReachable(opener) && openerModal.contains(opener) && active === opener) {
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
        || Boolean(ownDialog?.contains(active))
        || !openerModal.contains(active);
      if (!focusIsOrphaned) return;
      if (isOpenerReachable(opener) && openerModal.contains(opener)) {
        focusRestoredTarget(opener);
        return;
      }
      const fallback = fallbackRefLatest.current?.current;
      if (isOpenerReachable(fallback) && openerModal.contains(fallback)) {
        focusRestoredTarget(fallback);
        return;
      }
      const modalFallback = openerModal.querySelector<HTMLElement>(PARENT_MODAL_FALLBACK_SELECTOR);
      if (modalFallback && isOpenerReachable(modalFallback)) {
        if (modalFallback.tabIndex < 0 && !modalFallback.hasAttribute("tabindex")) {
          modalFallback.tabIndex = -1;
        }
        focusRestoredTarget(modalFallback);
      }
      return;
    }

    // The last overlay is closed: a later one must not find the way back to this one's control.
    const lastPageOpener = pageOpener;
    pageOpener = null;
    if (isOpenerReachable(opener) && active === opener) {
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
    if (isOpenerReachable(opener)) {
      focusRestoredTarget(opener);
      return;
    }
    const fallback = [fallbackRefLatest.current?.current, lastPageOpener].find(isOpenerReachable);
    if (fallback) {
      focusRestoredTarget(fallback);
      return;
    }
    // The save removed its own opener (an approved change has no Approve button): go on from the page's title.
    focusPageTitle();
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

  useLayoutEffect(() => {
    if (isOpen) {
      wasOpenRef.current = true;
      pendingRestoreRef.current = false;
      return;
    }
    if (!wasOpenRef.current) return;

    const ownDialog = ownDialogRefLatest.current?.current ?? null;
    const isDialogClosedForFocus =
      ownDialog instanceof HTMLDialogElement
      && (!isDialogElementOpen(ownDialog)
        || (ownDialog.getAttribute(DIALOG_CLOSING_ATTR) === "true" && !ownDialog.open));
    if (isDialogClosedForFocus) {
      wasOpenRef.current = false;
      pendingRestoreRef.current = false;
      restore();
    }
  }, [isOpen, restore]);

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
