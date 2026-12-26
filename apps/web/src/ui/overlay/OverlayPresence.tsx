import {
  createContext,
  Fragment,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { EmptyStateHeadingLevel } from "../headingLevel";

export const DRAWER_CLOSING_ATTR = "data-oc-drawer-closing";

export type OverlayPresenceRegistry = {
  registerDialog: (dialog: HTMLDialogElement, options?: { managedExit?: boolean }) => void;
  unregisterDialog: (dialog: HTMLDialogElement) => void;
  notifyClosed: (dialog?: HTMLDialogElement | null) => void;
};

const OverlayPresenceOpenContext = createContext<boolean | null>(null);
const OverlayPresenceRegistryContext = createContext<OverlayPresenceRegistry | null>(null);

/** Resets `OverlayPresence` context inside an overlay so nested overlays (e.g. Discard AlertDialog) track their own open state. */
export function OverlayPresenceReset({ children }: { children: ReactNode }) {
  return (
    <OverlayPresenceOpenContext.Provider value={null}>
      <OverlayPresenceRegistryContext.Provider value={null}>
        <EmptyStateHeadingLevel.Provider value={3}>{children}</EmptyStateHeadingLevel.Provider>
      </OverlayPresenceRegistryContext.Provider>
    </OverlayPresenceOpenContext.Provider>
  );
}

/** True when the user's system or browser requests reduced motion (`prefers-reduced-motion: reduce`). */
export function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined"
    && typeof window.matchMedia === "function"
    && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/**
 * Parses a computed CSS `transitionDuration` or `animationDuration` list (e.g. `"0.3s, 0.125s"` or `"125ms"`)
 * into the largest finite duration in milliseconds. Returns `0` when none is set.
 */
export function parseCssDurationMs(raw: string | null | undefined): number {
  if (!raw) return 0;
  let maxMs = 0;
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    let ms = 0;
    if (trimmed.endsWith("ms")) {
      ms = Number.parseFloat(trimmed.slice(0, -2));
    } else if (trimmed.endsWith("s")) {
      ms = Number.parseFloat(trimmed.slice(0, -1)) * 1000;
    }
    if (Number.isFinite(ms) && ms > maxMs) {
      maxMs = ms;
    }
  }
  return maxMs;
}

/** Returns true while a native `<dialog>` is open modally (`[open]`) or as a top-layer popover (`:popover-open`). */
export function isDialogElementOpen(dialog: HTMLElement | null): boolean {
  if (!dialog || !dialog.isConnected) return false;
  if (dialog instanceof HTMLDialogElement && dialog.open) return true;
  try {
    return dialog.matches(":popover-open");
  } catch {
    return false;
  }
}

/**
 * Invokes `onClosed` once when `dialog` exits modal/popover open state OR is detached from the DOM.
 * Native `<dialog>` queues `"close"` asynchronously, so if React unmounts the element immediately
 * after `dialog.close()` (as Astryx's `Drawer` does in `transitionend`), `"close"` may never reach
 * listeners; observing `open` mutations and parent detachment guarantees deterministic notification.
 */
export function watchDialogClose(dialog: HTMLDialogElement, onClosed: () => void): () => void {
  let done = false;
  let attrObserver: MutationObserver | null = null;
  let parentObserver: MutationObserver | null = null;
  const root = dialog.ownerDocument?.body ?? dialog.parentNode;

  const cleanup = () => {
    dialog.removeEventListener("close", check);
    dialog.removeEventListener("toggle", check);
    attrObserver?.disconnect();
    parentObserver?.disconnect();
    attrObserver = null;
    parentObserver = null;
  };

  const finish = () => {
    if (done) return;
    done = true;
    cleanup();
    onClosed();
  };

  const check = () => {
    if (!isDialogElementOpen(dialog)) {
      finish();
    }
  };

  if (!isDialogElementOpen(dialog)) {
    queueMicrotask(finish);
    return () => {
      done = true;
    };
  }

  dialog.addEventListener("close", check);
  dialog.addEventListener("toggle", check);

  if (typeof MutationObserver !== "undefined") {
    attrObserver = new MutationObserver(check);
    attrObserver.observe(dialog, { attributes: true, attributeFilter: ["open"] });
    if (root) {
      parentObserver = new MutationObserver(check);
      parentObserver.observe(root, { childList: true, subtree: true });
    }
  }

  return () => {
    done = true;
    cleanup();
  };
}

/**
 * Returns a body-scoped theme container (`document.body.querySelector("[data-astryx-theme]")`,
 * falling back to `document.body`) for portaling shared overlays so exiting/closed drawers and
 * dialogs stay inside `document.body` (valid HTML and observable by `watchDialogClose`) while
 * still inheriting every Astryx theme radius, colour, and motion token from `<html>`.
 */
export function getOverlayPortalContainer(): HTMLElement | null {
  if (typeof document === "undefined" || !document.body) return null;
  return document.body.querySelector<HTMLElement>("[data-astryx-theme]") ?? document.body;
}

/** Selector matching any currently open, non-exiting modal `<dialog>` (`FormDrawer`, `FormDialog`, `ConfirmDialog`, etc.). */
export const ACTIVE_MODAL_SELECTOR =
  `dialog[aria-modal="true"][open]:not([data-oc-dialog-closing="true"]):not([${DRAWER_CLOSING_ATTR}="true"])`;

const EXPANDED_POPUP_TRIGGER_SELECTOR =
  '[aria-expanded="true"][aria-haspopup="menu"], [aria-expanded="true"][aria-haspopup="listbox"], [aria-expanded="true"][role="combobox"]';

function isVisiblePopupElement(element: Element): boolean {
  if (element.closest('[hidden], [aria-hidden="true"], [inert]')) return false;
  const popover = element.closest("[popover]");
  if (popover) {
    try {
      return popover.matches(":popover-open");
    } catch {
      return popover.getClientRects().length > 0;
    }
  }
  return element.getClientRects().length > 0;
}

/** True when any menu, combobox popup, or listbox is currently open on screen. */
export function hasOpenMenuOrListbox(): boolean {
  if (typeof document === "undefined") return false;
  // A trigger can still say `aria-expanded="true"` after a click elsewhere dismissed its popup;
  // when the popup it controls is in the page, whether that popup is on screen decides. The still copy of the page
  // behind Settings keeps the open trigger it was opened from, but it is inert and controls nothing.
  for (const trigger of document.querySelectorAll(EXPANDED_POPUP_TRIGGER_SELECTOR)) {
    if (trigger.closest("[inert]")) continue;
    const popupId = trigger.getAttribute("aria-controls");
    const popup = popupId ? document.getElementById(popupId) : null;
    if (popup === null || isVisiblePopupElement(popup)) return true;
  }
  for (const popup of document.querySelectorAll('[role="menu"], [role="listbox"]')) {
    if (isVisiblePopupElement(popup)) return true;
  }
  return false;
}

/** Astryx's toast area. Its name is in the reader's language, so its role and its popover tell it. */
const TOAST_VIEWPORT_SELECTOR = '[role="region"][popover="manual"]';
/** Astryx's side panels (`FormDrawer`, `InfoDrawer`, `PeekPanel`) and their pinned `LayoutFooter`. */
const SIDE_PANEL_SELECTOR = "dialog.astryx-drawer";
const PANEL_FOOTER_SELECTOR = ".astryx-layout-footer";
/** The edge inset Astryx's toast viewport sits at (LayerProvider's declared layer inset, `0px` when unset). */
const TOAST_BLOCK_END_INSET = "--astryx-layer-inset-block-end";

type PanelWatcher = {
  panel: HTMLDialogElement;
  footers: Set<HTMLElement>;
  resizeObserver: ResizeObserver | null;
  mutationObserver: MutationObserver | null;
  stopClose: () => void;
};

let toastViewport: HTMLElement | null = null;
const watchedPanels = new Map<HTMLDialogElement, PanelWatcher>();
const watchedClosingModals = new Map<HTMLDialogElement, () => void>();
const pendingRaiseFrames = new Set<number>();
let windowResizeBound = false;
let toastPlacementFrame: number | null = null;

function cancelPendingPlacementFrame(): void {
  if (toastPlacementFrame !== null && typeof window !== "undefined") {
    window.cancelAnimationFrame(toastPlacementFrame);
    toastPlacementFrame = null;
  }
}

function cancelPendingRaiseFrames(): void {
  if (typeof window !== "undefined") {
    for (const frame of pendingRaiseFrames) {
      window.cancelAnimationFrame(frame);
    }
  }
  pendingRaiseFrames.clear();
}

function syncWindowResizeListener(): void {
  if (typeof window === "undefined") return;
  const shouldListen = watchedPanels.size > 0;
  if (shouldListen && !windowResizeBound) {
    window.addEventListener("resize", scheduleUpdateToastInset);
    windowResizeBound = true;
  } else if (!shouldListen && windowResizeBound) {
    window.removeEventListener("resize", scheduleUpdateToastInset);
    windowResizeBound = false;
  }
}

function unwatchPanel(panel: HTMLDialogElement): void {
  const watcher = watchedPanels.get(panel);
  if (!watcher) return;
  watchedPanels.delete(panel);
  watcher.stopClose();
  watcher.resizeObserver?.disconnect();
  watcher.mutationObserver?.disconnect();
  watcher.footers.clear();
  syncWindowResizeListener();
  if (watchedPanels.size === 0) {
    cancelPendingPlacementFrame();
  }
}

function clearAllPanelWatchers(): void {
  for (const panel of [...watchedPanels.keys()]) {
    unwatchPanel(panel);
  }
  for (const [modal, stop] of [...watchedClosingModals.entries()]) {
    watchedClosingModals.delete(modal);
    stop();
  }
  cancelPendingPlacementFrame();
  cancelPendingRaiseFrames();
}

/** Open, non-closing side panels (`FormDrawer`, `InfoDrawer`, `PeekPanel`). */
function openSidePanels(): HTMLDialogElement[] {
  const panels: HTMLDialogElement[] = [];
  for (const panel of document.querySelectorAll<HTMLDialogElement>(SIDE_PANEL_SELECTOR)) {
    if (!isDialogElementOpen(panel) || panel.getAttribute(DRAWER_CLOSING_ATTR) === "true") continue;
    panels.push(panel);
  }
  return panels;
}

/** The pinned footer of an open side panel, not a footer nested in its scrolling content. */
function panelFooters(panel: HTMLDialogElement): HTMLElement[] {
  const footers: HTMLElement[] = [];
  for (const footer of panel.querySelectorAll<HTMLElement>(PANEL_FOOTER_SELECTOR)) {
    if (footer.parentElement?.closest(".astryx-layout-content, dialog") === panel) footers.push(footer);
  }
  return footers;
}

/** Updates `--astryx-layer-inset-block-end` from currently watched panel footers without touching observers. */
function applyToastInset(): void {
  const viewport = toastViewport;
  if (!viewport?.isConnected) {
    clearAllPanelWatchers();
    return;
  }
  let covered = 0;
  for (const watcher of watchedPanels.values()) {
    for (const footer of watcher.footers) {
      if (!footer.isConnected) continue;
      const rect = footer.getBoundingClientRect();
      if (rect.height > 0) {
        const bottomInset = window.innerHeight - rect.top;
        if (bottomInset > covered) covered = bottomInset;
      }
    }
  }
  const nextValue = covered > 0 ? `${Math.ceil(covered)}px` : "";
  if (viewport.style.getPropertyValue(TOAST_BLOCK_END_INSET) === nextValue) return;
  if (nextValue) {
    viewport.style.setProperty(TOAST_BLOCK_END_INSET, nextValue);
  } else {
    viewport.style.removeProperty(TOAST_BLOCK_END_INSET);
  }
}

function scheduleUpdateToastInset(): void {
  if (typeof window === "undefined" || toastPlacementFrame !== null) return;
  toastPlacementFrame = window.requestAnimationFrame(() => {
    toastPlacementFrame = null;
    applyToastInset();
  });
}

function syncPanelFooters(watcher: PanelWatcher): boolean {
  const currentFooters = new Set(panelFooters(watcher.panel));
  let changed = false;
  for (const existing of [...watcher.footers]) {
    if (!currentFooters.has(existing)) {
      watcher.resizeObserver?.unobserve(existing);
      watcher.footers.delete(existing);
      changed = true;
    }
  }
  for (const footer of currentFooters) {
    if (!watcher.footers.has(footer)) {
      watcher.footers.add(footer);
      watcher.resizeObserver?.observe(footer);
      changed = true;
    }
  }
  return changed;
}

function watchPanel(panel: HTMLDialogElement): void {
  const existing = watchedPanels.get(panel);
  if (existing) {
    syncPanelFooters(existing);
    return;
  }

  const resizeObserver = typeof ResizeObserver !== "undefined"
    ? new ResizeObserver(() => {
        applyToastInset();
      })
    : null;

  const watcher: PanelWatcher = {
    panel,
    footers: new Set(),
    resizeObserver,
    mutationObserver: null,
    stopClose: () => {},
  };

  watcher.stopClose = watchDialogClose(panel, () => {
    unwatchPanel(panel);
    applyToastInset();
  });

  if (typeof MutationObserver !== "undefined") {
    const mutationObserver = new MutationObserver(() => {
      if (!isDialogElementOpen(panel) || panel.getAttribute(DRAWER_CLOSING_ATTR) === "true") {
        unwatchPanel(panel);
        applyToastInset();
        return;
      }
      if (syncPanelFooters(watcher)) {
        applyToastInset();
      }
    });
    mutationObserver.observe(panel, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: [DRAWER_CLOSING_ATTR],
    });
    watcher.mutationObserver = mutationObserver;
  }

  watchedPanels.set(panel, watcher);
  syncPanelFooters(watcher);
  syncWindowResizeListener();
}

/**
 * Keeps toasts clear of side-panel footers: while a drawer or peek with a pinned footer is open, the
 * toast viewport's block-end inset is the height that footer covers at the bottom of the screen, so a
 * toast raised after a save or record creation sits above the panel's buttons instead of on top of
 * them. Each open side panel gets one stable observer set created when it opens and disconnected when
 * it closes, with zero steady-state animation frame loop while nothing changes.
 */
export function placeToastViewport(): void {
  if (typeof document === "undefined") return;
  const found = document.querySelector<HTMLElement>(TOAST_VIEWPORT_SELECTOR);
  if (found) toastViewport = found;
  const viewport = toastViewport;
  if (!viewport?.isConnected) {
    clearAllPanelWatchers();
    return;
  }

  const panels = openSidePanels();
  const openSet = new Set(panels);
  for (const watched of [...watchedPanels.keys()]) {
    if (!openSet.has(watched)) {
      unwatchPanel(watched);
    }
  }
  for (const panel of panels) {
    watchPanel(panel);
  }
  applyToastInset();

  const closingModals = new Set<HTMLDialogElement>();
  for (const modal of document.querySelectorAll<HTMLDialogElement>('dialog[aria-modal="true"][open]')) {
    if (modal.getAttribute(DRAWER_CLOSING_ATTR) === "true" || modal.getAttribute("data-oc-dialog-closing") === "true") {
      closingModals.add(modal);
    }
  }
  for (const [modal, stop] of [...watchedClosingModals.entries()]) {
    if (!closingModals.has(modal)) {
      watchedClosingModals.delete(modal);
      stop();
    }
  }
  for (const modal of closingModals) {
    if (watchedClosingModals.has(modal)) continue;
    const stop = watchDialogClose(modal, () => {
      watchedClosingModals.delete(modal);
      if (typeof window === "undefined") return;
      const frame = window.requestAnimationFrame(() => {
        pendingRaiseFrames.delete(frame);
        raiseToastViewport();
      });
      pendingRaiseFrames.add(frame);
    });
    watchedClosingModals.set(modal, stop);
  }
}

/**
 * Re-promotes Astryx's top-layer `ToastViewport` (`TOAST_VIEWPORT_SELECTOR`)
 * above any open non-modal `InfoDrawer` or `PeekPanel` (`popover="manual"`) so toasts remain
 * clickable even when a non-modal drawer opens on the same render a toast is raised or a previous
 * modal drawer is mid-exit, and places it above any open panel footer (`placeToastViewport`).
 */
export function raiseToastViewport(): void {
  if (typeof document === "undefined") return;
  placeToastViewport();
  if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return;
  const region = document.querySelector<HTMLElement>(TOAST_VIEWPORT_SELECTOR);
  if (!region) return;
  const popover = region.closest<HTMLElement>("[popover]");
  if (!popover) return;
  try {
    if (popover.matches(":popover-open")) {
      popover.hidePopover();
      popover.showPopover();
    }
  } catch {
    // Ignore if popover state changed between check and promotion.
  }
}

/**
 * Moves focus to `getTarget()` immediately when no modal `<dialog>` is open, or right after any
 * currently open modal `<dialog>` finishes closing so modal inertness never silently drops caller
 * focus restoration during an overlay's exit transition.
 */
export function focusAfterClosingModals(getTarget: () => HTMLElement | null | undefined): () => void {
  if (typeof document === "undefined") return () => {};
  const openModals = Array.from(document.querySelectorAll<HTMLDialogElement>('dialog[aria-modal="true"][open]'));
  if (openModals.length === 0) {
    const target = getTarget();
    if (target?.isConnected) target.focus({ preventScroll: true });
    return () => {};
  }

  let cancelled = false;
  const frames = new Set<number>();
  const cleanups: Array<() => void> = [];

  const attemptFocus = () => {
    if (cancelled) return;
    if (document.querySelector('dialog[aria-modal="true"][open]')) return;
    const target = getTarget();
    if (target?.isConnected) target.focus({ preventScroll: true });
  };

  const onModalClosed = () => {
    if (cancelled) return;
    queueMicrotask(() => {
      attemptFocus();
      if (cancelled) return;
      const frame = window.requestAnimationFrame(() => {
        frames.delete(frame);
        attemptFocus();
      });
      frames.add(frame);
    });
  };

  for (const modal of openModals) {
    cleanups.push(watchDialogClose(modal, onModalClosed));
  }

  return () => {
    cancelled = true;
    for (const frame of frames) window.cancelAnimationFrame(frame);
    frames.clear();
    for (const cleanup of cleanups) cleanup();
  };
}

/**
 * Resolves an overlay's effective open state by combining its own `isOpen` prop with any enclosing
 * `OverlayPresence` context. When `OverlayPresence` flips from active to inactive, `isOpen` becomes `false`
 * while `presence` keeps a stable object identity so overlays stay mounted through their exit transition.
 */
export function useOverlayPresence(propIsOpen?: boolean): {
  isOpen: boolean;
  presence: OverlayPresenceRegistry | null;
} {
  const openFromContext = useContext(OverlayPresenceOpenContext);
  const presence = useContext(OverlayPresenceRegistryContext);
  const isOpen = (propIsOpen ?? true) && (openFromContext ?? true);
  return { isOpen, presence };
}

/**
 * Keeps displaying the last open value (title, subtitle, body, footer) while an overlay plays its closing
 * transition so closing never flashes blank content. Clears the retained reference once closed.
 */
export function useRetainedWhileOpen<T>(isOpen: boolean, value: T, keepWhileClosing = true): T {
  const retainedRef = useRef<T>(value);
  const hasOpenedRef = useRef(isOpen);

  if (isOpen) {
    hasOpenedRef.current = true;
    retainedRef.current = value;
    return value;
  }
  if (!keepWhileClosing || !hasOpenedRef.current) {
    retainedRef.current = value;
    return value;
  }
  return retainedRef.current;
}

/**
 * Marks a Drawer-backed overlay (`FormDrawer`, `InfoDrawer`, `PeekPanel`) as closing and inert
 * throughout its slide-out transition (`data-oc-drawer-closing="true"` + `dialog.inert = true`),
 * cleaning up on `watchDialogClose` or during React's mutation phase before child `<Drawer>`
 * layout effects run on a mid-exit reopen. Returns `effectiveClosing` synchronously on the
 * `true -> false` render so `useRetainedWhileOpen` never drops content for one frame.
 */
export function useDrawerClosingState(
  isOpen: boolean,
  dialogElRef: { readonly current: HTMLDialogElement | null },
): boolean {
  const [isClosing, setIsClosing] = useState(false);
  const wasOpenRef = useRef(isOpen);
  const effectiveClosing = !isOpen && (isClosing || wasOpenRef.current);

  useLayoutEffect(() => {
    wasOpenRef.current = isOpen;
    const dialog = dialogElRef.current;
    if (isOpen || !dialog || !isDialogElementOpen(dialog)) {
      if (dialog) {
        dialog.removeAttribute(DRAWER_CLOSING_ATTR);
        dialog.inert = false;
      }
      setIsClosing(false);
      return;
    }

    dialog.setAttribute(DRAWER_CLOSING_ATTR, "true");
    dialog.inert = true;
    setIsClosing(true);

    const stopWatching = watchDialogClose(dialog, () => {
      dialog.removeAttribute(DRAWER_CLOSING_ATTR);
      dialog.inert = false;
      setIsClosing(false);
    });

    return () => {
      stopWatching();
      dialog.removeAttribute(DRAWER_CLOSING_ATTR);
      dialog.inert = false;
    };
  }, [isOpen, dialogElRef]);

  return effectiveClosing;
}

/**
 * Registers a Drawer-backed overlay (`FormDrawer`, `InfoDrawer`, `PeekPanel`) with any enclosing
 * `OverlayPresence` so the presence waits for Astryx's exit transition (`transitionend` -> `close`/`toggle`
 * or `<dialog>` removal) before unmounting the caller's subtree.
 */
export function useDrawerPresenceSync(
  isOpen: boolean,
  presence: OverlayPresenceRegistry | null,
  dialogElRef: { readonly current: HTMLDialogElement | null },
): (dialog: HTMLDialogElement | null) => void {
  const prevDialogRef = useRef<HTMLDialogElement | null>(null);
  const wasOpenRef = useRef(isOpen);

  const syncDialog = useCallback((dialog: HTMLDialogElement | null) => {
    const previous = prevDialogRef.current;
    if (previous && previous !== dialog) {
      presence?.unregisterDialog(previous);
    }
    prevDialogRef.current = dialog;
    if (dialog) {
      presence?.registerDialog(dialog);
    }
  }, [presence]);

  useEffect(() => {
    const dialog = dialogElRef.current;
    if (dialog && dialog !== prevDialogRef.current) {
      syncDialog(dialog);
    }
  });

  useEffect(() => {
    return () => {
      if (prevDialogRef.current) {
        presence?.unregisterDialog(prevDialogRef.current);
        prevDialogRef.current = null;
      }
    };
  }, [presence]);

  useEffect(() => {
    const dialog = dialogElRef.current ?? prevDialogRef.current;
    if (isOpen && dialog) {
      presence?.registerDialog(dialog);
    }
  }, [isOpen, presence, dialogElRef]);

  useEffect(() => {
    const wasOpen = wasOpenRef.current;
    wasOpenRef.current = isOpen;
    if (!presence || isOpen || !wasOpen) return;

    const dialog = dialogElRef.current ?? prevDialogRef.current;
    if (!dialog || !isDialogElementOpen(dialog)) {
      presence.notifyClosed(dialog);
      return;
    }

    return watchDialogClose(dialog, () => {
      presence.notifyClosed(dialog);
    });
  }, [isOpen, presence, dialogElRef]);

  return syncDialog;
}

type ActiveValue<T> = Exclude<T, null | undefined | false>;

/**
 * Keeps a conditionally shown overlay (`FormDrawer`, `InfoDrawer`, `PeekPanel`, `FormDialog`,
 * `ConfirmDialog`, `ReasonDialog`, `InfoDialog`, or any wrapper around them) mounted through its exit
 * transition when `value` becomes falsy (`null`, `undefined`, or `false`), retaining the last truthy
 * `value` so title and body never flash empty, then unmounts cleanly once the exit finishes so the next
 * open starts with fresh state.
 */
export function OverlayPresence<T>({
  value,
  children,
}: {
  value: T;
  children: ReactNode | ((active: ActiveValue<T>) => ReactNode);
}) {
  const isActive = value !== null && value !== undefined && value !== false;
  const [mounted, setMounted] = useState(isActive);
  const [wasActive, setWasActive] = useState(isActive);
  const [retained, setRetained] = useState<ActiveValue<T> | null>(
    isActive ? (value as ActiveValue<T>) : null,
  );
  const [session, setSession] = useState(0);

  const isActiveRef = useRef(isActive);
  isActiveRef.current = isActive;
  const dialogsRef = useRef(new Set<HTMLDialogElement>());
  const managedDialogsRef = useRef(new Set<HTMLDialogElement>());

  if (isActive) {
    const nextValue = value as ActiveValue<T>;
    if (!wasActive) {
      dialogsRef.current.clear();
      managedDialogsRef.current.clear();
      setWasActive(true);
      setMounted(true);
      setRetained(nextValue);
      setSession((current) => current + 1);
    } else if (!Object.is(retained, nextValue)) {
      setRetained(nextValue);
    }
  } else if (wasActive) {
    setWasActive(false);
  }

  const finishClose = useCallback(() => {
    if (isActiveRef.current) return;
    dialogsRef.current.clear();
    managedDialogsRef.current.clear();
    setMounted(false);
    setRetained(null);
  }, []);

  const registerDialog = useCallback(
    (dialog: HTMLDialogElement, options?: { managedExit?: boolean }) => {
      dialogsRef.current.add(dialog);
      if (options?.managedExit) {
        managedDialogsRef.current.add(dialog);
      }
    },
    [],
  );

  const unregisterDialog = useCallback((dialog: HTMLDialogElement) => {
    dialogsRef.current.delete(dialog);
    if (isActiveRef.current) {
      managedDialogsRef.current.delete(dialog);
      return;
    }
    if (managedDialogsRef.current.has(dialog)) {
      return;
    }
    if (dialogsRef.current.size === 0 && managedDialogsRef.current.size === 0) {
      finishClose();
    }
  }, [finishClose]);

  const notifyClosed = useCallback((dialog?: HTMLDialogElement | null) => {
    if (isActiveRef.current) return;
    if (dialog) {
      dialogsRef.current.delete(dialog);
      managedDialogsRef.current.delete(dialog);
    } else {
      dialogsRef.current.clear();
      managedDialogsRef.current.clear();
    }
    if (dialogsRef.current.size === 0 && managedDialogsRef.current.size === 0) {
      finishClose();
    }
  }, [finishClose]);

  // Safety net while closing: if no dialog registered (e.g. child returned null) or all registered
  // dialogs finished closing without firing a callback, unmount cleanly after their computed exit duration.
  useEffect(() => {
    if (!mounted || isActive) return;

    let cancelled = false;
    let frame1 = 0;
    let frame2 = 0;
    let backstop = 0;
    const cleanups: Array<() => void> = [];

    const checkAllClosed = () => {
      if (cancelled || isActiveRef.current) return;
      for (const dialog of [...dialogsRef.current]) {
        if (!managedDialogsRef.current.has(dialog) && !isDialogElementOpen(dialog)) {
          dialogsRef.current.delete(dialog);
        }
      }
      if (dialogsRef.current.size === 0 && managedDialogsRef.current.size === 0) {
        finishClose();
      }
    };

    const scheduleCheck = () => {
      if (cancelled || isActiveRef.current) return;
      const openDialogs = [...dialogsRef.current].filter((dialog) => isDialogElementOpen(dialog));
      if (openDialogs.length === 0 && managedDialogsRef.current.size === 0) {
        finishClose();
        return;
      }

      let maxDurationMs = 0;
      for (const dialog of openDialogs) {
        const style = window.getComputedStyle(dialog);
        const durationMs = Math.max(
          parseCssDurationMs(style.transitionDuration),
          parseCssDurationMs(style.animationDuration),
        );
        if (durationMs > maxDurationMs) maxDurationMs = durationMs;

        if (!managedDialogsRef.current.has(dialog)) {
          cleanups.push(watchDialogClose(dialog, checkAllClosed));
        }
      }

      if (maxDurationMs > 0) {
        backstop = window.setTimeout(
          finishClose,
          Math.max(Math.ceil(maxDurationMs * 3), maxDurationMs + 350),
        );
      } else if (managedDialogsRef.current.size > 0) {
        backstop = window.setTimeout(finishClose, 1_000);
      } else {
        // Reduced motion or zero computed duration: verify on the next paint frame.
        frame2 = window.requestAnimationFrame(checkAllClosed);
      }
    };

    // Wait one paint frame so child useLayoutEffect/useEffect hooks have started closing transitions.
    frame1 = window.requestAnimationFrame(scheduleCheck);

    return () => {
      cancelled = true;
      window.cancelAnimationFrame(frame1);
      window.cancelAnimationFrame(frame2);
      window.clearTimeout(backstop);
      for (const cleanup of cleanups) cleanup();
    };
  }, [mounted, isActive, finishClose]);

  const registry = useMemo<OverlayPresenceRegistry>(
    () => ({ registerDialog, unregisterDialog, notifyClosed }),
    [registerDialog, unregisterDialog, notifyClosed],
  );

  if (!mounted || retained === null) return null;

  return (
    <OverlayPresenceRegistryContext.Provider value={registry}>
      <OverlayPresenceOpenContext.Provider value={isActive}>
        <Fragment key={session}>
          {typeof children === "function" ? children(retained) : children}
        </Fragment>
      </OverlayPresenceOpenContext.Provider>
    </OverlayPresenceRegistryContext.Provider>
  );
}
