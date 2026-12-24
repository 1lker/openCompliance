import { shortcuts } from "../shortcuts";
import { ShortcutTooltip } from "../ShortcutTooltip";
import { useTranslation } from "react-i18next";
import { BackLink } from "../layout/BackLink";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { Heading } from "@astryxdesign/core/Heading";
import { useFocusTrap } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Layout, LayoutContent, LayoutFooter, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import "../ui.css";
import "./panel.css";
import { PanelSurfaceContext } from "./panelSurface";
import { useFocusableScrollRegion } from "../useFocusableScrollRegion";
import {
  ACTIVE_MODAL_SELECTOR,
  getOverlayPortalContainer,
  hasOpenMenuOrListbox,
  isDialogElementOpen,
  OverlayPresenceReset,
  placeToastViewport,
  raiseToastViewport,
  useDrawerClosingState,
  useDrawerPresenceSync,
  useOverlayPresence,
  useRetainedWhileOpen,
  watchDialogClose,
} from "./OverlayPresence";
import { OverlayFooterActions } from "./OverlayFooterActions";
import { usePaneBox, usePeekPane } from "./PeekPane";
import { usePeekReservesPage } from "./peekReserve";
import {
  findFilterControlTarget,
  findMainContainer,
  findPageFallbackTarget,
  findRegionActionTarget,
  focusFallbackTarget,
  focusRestoredTarget,
  isElementVisible,
  isUsableFallbackTarget,
} from "./useRestoreOverlayFocus";
import { useCloseOnOutsidePress } from "./useCloseOnOutsidePress";
import { useScrollEdges } from "./useScrollEdges";
import { WIDE_PEEK_WIDTH } from "./widths";
import { shareMenus } from "../commandActions";
import { translate as commonText } from "../../i18n/common";

const MENU_OR_LISTBOX_SELECTOR =
  '[role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';
const TRANSIENT_OPENER_SELECTOR = `dialog, [popover], ${MENU_OR_LISTBOX_SELECTOR}`;
const INTERACTIVE_OPENER_SELECTOR =
  'a[href], button, summary, input, select, textarea, [role="button"], [role="link"]';
const CURRENT_ROW_OPENER_SELECTOR =
  '.oc-register-table [aria-current="true"]:not(.oc-row-trigger), .oc-outline [data-tree-id][aria-current="true"]';

function isInteractiveOpener(element: HTMLElement): boolean {
  if (element.matches(INTERACTIVE_OPENER_SELECTOR)) return true;
  const tabIndexAttr = element.getAttribute("tabindex");
  return tabIndexAttr !== null && Number.parseInt(tabIndexAttr, 10) >= 0;
}

function findCurrentRowOpener(): HTMLElement | null {
  if (typeof document === "undefined") return null;
  const candidate = document.querySelector<HTMLElement>(CURRENT_ROW_OPENER_SELECTOR);
  if (!candidate || candidate.closest("dialog")) return null;
  return candidate;
}

function isSameTableRow(a: HTMLElement | null, b: HTMLElement): boolean {
  if (!a || !a.isConnected) return false;
  if (a === b) return true;
  const rowA = a.closest("tr");
  const rowB = b.closest("tr");
  return rowA !== null && rowA === rowB;
}

function trimTrailingSlash(pathname: string): string {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

function readCurrentViewLocation(): { pathname: string; view: string | null } | null {
  if (typeof window === "undefined") return null;
  return {
    pathname: trimTrailingSlash(window.location.pathname),
    view: new URLSearchParams(window.location.search).get("view"),
  };
}

function findMainHeading(): HTMLElement | null {
  const main = findMainContainer();
  if (!main) return null;
  const heading = main.querySelector<HTMLElement>("h1");
  return isUsableFallbackTarget(heading) ? heading : null;
}

function isStillOnSameView(
  openerLocation: { pathname: string; view: string | null } | null,
  openerHeading: HTMLElement | null,
  isMounted: boolean,
  main: HTMLElement | null,
): boolean {
  const currentLocation = readCurrentViewLocation();
  if (
    openerLocation !== null
    && currentLocation !== null
    && (currentLocation.pathname !== openerLocation.pathname || currentLocation.view !== openerLocation.view)
  ) {
    return false;
  }
  if (openerHeading !== null && !openerHeading.isConnected) {
    return false;
  }
  if (openerHeading === null && !isMounted && main?.querySelector(".oc-page-region")) {
    return false;
  }
  return true;
}

function findRowControlInTable(tableRoot: HTMLElement): HTMLElement | null {
  if (!isUsableFallbackTarget(tableRoot)) return null;
  for (const selector of ["tbody a[href]", "tbody button:not(:disabled)"] as const) {
    for (const candidate of tableRoot.querySelectorAll<HTMLElement>(selector)) {
      if (isUsableFallbackTarget(candidate)) return candidate;
    }
  }
  return null;
}

function findTableElement(tableRoot: HTMLElement): HTMLElement | null {
  if (!isUsableFallbackTarget(tableRoot)) return null;
  const table = tableRoot.matches("table") ? tableRoot : tableRoot.querySelector<HTMLElement>("table");
  return isUsableFallbackTarget(table) ? table : null;
}

function findLiveRegisterTableTarget(tables: readonly HTMLElement[]): HTMLElement | null {
  for (const selector of ["tbody a[href]", "tbody button:not(:disabled)"] as const) {
    for (const table of tables) {
      for (const candidate of table.querySelectorAll<HTMLElement>(selector)) {
        if (isUsableFallbackTarget(candidate)) return candidate;
      }
    }
  }
  for (const table of tables) {
    const tableEl = findTableElement(table);
    if (tableEl) return tableEl;
  }
  return null;
}

function findFallbackFocusTarget(
  openerTable: HTMLElement | null,
  openerRegion: HTMLElement | null,
  main: HTMLElement | null,
): HTMLElement | null {
  // 1. Remaining row control or the table itself in the opening register table.
  if (openerTable?.isConnected) {
    const rowControl = findRowControlInTable(openerTable);
    if (rowControl) return rowControl;
    const tableEl = findTableElement(openerTable);
    if (tableEl) return tableEl;
  }

  // 2. Keep focus inside the opening section when its table unmounted for an EmptyState while
  //    another unrelated section on the page still holds a register table.
  if (openerRegion?.isConnected) {
    const regionTables = Array.from(openerRegion.querySelectorAll<HTMLElement>(".oc-register-table")).filter(
      (table) => table !== openerTable && isUsableFallbackTarget(table),
    );
    const regionTableTarget = findLiveRegisterTableTarget(regionTables);
    if (regionTableTarget) return regionTableTarget;
    const regionAction = findRegionActionTarget(openerRegion);
    if (regionAction) return regionAction;
    const regionFilter = findFilterControlTarget(openerRegion);
    if (regionFilter) return regionFilter;
  }

  // 3. Remaining row control or table in another live register table inside main (e.g. sibling
  //    urgency group on My work after an emptied group unmounts, or a deep-linked peek whose opener was null).
  if (main) {
    const liveTables = Array.from(main.querySelectorAll<HTMLElement>(".oc-register-table")).filter(
      (table) => table !== openerTable && isUsableFallbackTarget(table),
    );
    const tableTarget = findLiveRegisterTableTarget(liveTables);
    if (tableTarget) return tableTarget;
  }

  // 4. Empty-state action, filter/search control, or the page heading inside main.
  return findPageFallbackTarget(main);
}

function isEditableTarget(target: EventTarget | null, isComposing = false) {
  if (isComposing) return true;
  if (!(target instanceof Element)) return false;
  if (target instanceof HTMLElement && target.isContentEditable) return true;
  return target.closest(
    'input, textarea, select, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"], [role="textbox"], [role="searchbox"], [role="combobox"]',
  ) !== null;
}

/**
 * Keeps Tab and Shift+Tab inside a peek while it covers the list (below 1024 px), with Astryx's focus trap.
 * It renders inside the `Drawer`, so the trap starts before the drawer moves focus in, and it holds the
 * panel only while the peek covers the list, so crossing 1024 px never moves focus.
 */
function CoveringPeekFocusTrap({ isActive, isCovering, dialogRef }: {
  isActive: boolean;
  isCovering: boolean;
  dialogRef: RefObject<HTMLDialogElement | null>;
}): null {
  const { containerRef } = useFocusTrap<HTMLDialogElement>({ isActive });
  useLayoutEffect(() => {
    containerRef.current = isCovering ? dialogRef.current : null;
  });
  return null;
}

export type PeekPanelProps = {
  /** Accessible name and heading of the peek. */
  title: string;
  /** Optional custom heading content (defaults to `title`; e.g., separator-wrapped machine identifiers). */
  titleContent?: ReactNode;
  /** The framework or connector the peek is about: its mark is drawn before the title. */
  mark?: MarkRef;
  /** Optional supporting line under the title (such as `<reference> · <kind>`). */
  subtitle?: ReactNode;
  /** The record's status mark: it sits in the header bar, before the reference line. */
  status?: ReactNode;
  /** Panel width: record peeks default to `wide` (half the window, from 40rem up to the theme's wide-panel cap); below 1024 px every panel fills the width. */
  size?: "default" | "wide";
  isOpen: boolean;
  onClose: () => void;
  /** Blocks Escape, Close, and record stepping while an in-peek mutation is running. */
  isBusy?: boolean;
  /** Applies `oc-whole-times` so dates and times inside the peek never split awkwardly across lines. */
  wholeTimes?: boolean;
  /** Moves to the previous record in the list (`K` shortcut). */
  onPrevious?: () => void;
  /** Moves to the next record in the list (`J` shortcut). */
  onNext?: () => void;
  /** Shows the Previous/Next controls even at the start or end of a single-item or bounded list. */
  hasNavigation?: boolean;
  /** Additional controls placed before the close button (such as a `MoreMenu`). */
  headerEndContent?: ReactNode;
  /**
   * End-aligned footer actions (such as `Open full record` or `Open connection`). No footer shows when absent.
   * Below 640 px two actions share one row; with three or more, the primary stays and the other buttons
   * move into a More menu.
   */
  footer?: ReactNode;
  /** Optional record identifier; when it changes while the peek stays open, focus moves back to the drawer heading. */
  focusKey?: string | number | null;
  children: ReactNode;
};

/**
 * Non-modal side peek over a list (DESIGN.md 1.1, 1.3 and 1.5, LAYOUT-SPEC §2 and §3):
 * slides in from the end edge with `hasScrim={false}`, stacks `PeekBlock`s at `gap={4}` with dividers,
 * supports `Escape` to close, `K`/`J` stepping, opener focus restoration, retained closing content, and
 * full width below 1024 px, where a side panel would leave only a strip of the list beside it; there
 * Tab stays inside the peek.
 */
export function PeekPanel({
  title,
  titleContent,
  mark,
  subtitle,
  status,
  size = "wide",
  isOpen,
  onClose,
  isBusy = false,
  wholeTimes = false,
  onPrevious,
  onNext,
  hasNavigation,
  headerEndContent,
  footer,
  focusKey,
  children,
}: PeekPanelProps) {
  const { t } = useTranslation("shell-home");
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const narrow = useIsNarrow();
  const compact = useIsCompact();
  // Inside the Settings dialog the peek opens in place: it covers the pane, with a back row to the section.
  const pane = usePeekPane();
  const paneBox = usePaneBox(pane?.element ?? null, pane !== null);
  const inPane = pane !== null && paneBox !== null;
  const onPeekOpenChange = pane?.onPeekOpenChange;
  const isOpenInPane = inPane && effectiveOpen;
  useEffect(() => {
    if (!isOpenInPane || !onPeekOpenChange) return;
    onPeekOpenChange(true);
    return () => onPeekOpenChange(false);
  }, [isOpenInPane, onPeekOpenChange]);
  // The focus trap runs from opening until `restore` has returned focus, so its own return never moves focus.
  const [isTrapOn, setIsTrapOn] = useState(effectiveOpen);
  if (effectiveOpen && !isTrapOn) setIsTrapOn(true);
  const headingElRef = useRef<HTMLElement | null>(null);
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const prevFocusKeyRef = useRef<string | number | null | undefined>(undefined);
  const mountedRef = useRef(false);
  const wasOpenRef = useRef(false);
  const pendingRestoreRef = useRef(false);
  const astryxTriggerRef = useRef<HTMLElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const openerTableRef = useRef<HTMLElement | null>(null);
  const openerRegionRef = useRef<HTMLElement | null>(null);
  const openerLocationRef = useRef<{ pathname: string; view: string | null } | null>(null);
  const openerHeadingRef = useRef<HTMLElement | null>(null);
  const externalFocusBeforeCloseRef = useRef<HTMLElement | null>(null);
  const syncDrawerDialog = useDrawerPresenceSync(effectiveOpen, presence, dialogElRef);
  const isClosing = useDrawerClosingState(effectiveOpen, dialogElRef);
  const { setScrollEl, setBodyEl } = useFocusableScrollRegion(effectiveOpen);
  const setBodyScrollEl = useScrollEdges(effectiveOpen, setScrollEl);
  // Beside a page (not covering it), the page's column moves out from under the peek where it has room.
  usePeekReservesPage(effectiveOpen && !compact && !inPane, dialogElRef);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    {
      title,
      titleContent,
      mark,
      subtitle,
      status,
      size,
      wholeTimes,
      hasNavigation,
      hasHeaderEndContent: Boolean(headerEndContent),
      footer,
      hasPrevious: onPrevious !== undefined,
      hasNext: onNext !== undefined,
      children,
    },
    isClosing,
  );

  const hasFooter = Boolean(retained.footer);
  useLayoutEffect(() => {
    placeToastViewport();
    if (!effectiveOpen) return;
    const frame = window.requestAnimationFrame(raiseToastViewport);
    return () => window.cancelAnimationFrame(frame);
  }, [effectiveOpen, hasFooter]);

  // Never retain live `headerEndContent` (`MoreMenu` / tooltip triggers) while closing: an open
  // depth-1 tooltip or menu inside an exiting peek stays registered in Astryx's layerStack and
  // intercepts Escape meant for a newly opened sibling modal drawer.
  const activeHeaderEndContent = effectiveOpen ? shareMenus(headerEndContent) : undefined;
  const showNav = retained.hasNavigation ?? (retained.hasPrevious || retained.hasNext);
  const stackHeaderControls = narrow && (showNav || retained.hasHeaderEndContent);

  const syncCurrentRowOpener = useCallback(() => {
    openerLocationRef.current ??= readCurrentViewLocation();
    if (!openerHeadingRef.current?.isConnected) {
      openerHeadingRef.current = findMainHeading();
    }
    const candidate = findCurrentRowOpener();
    if (!candidate) return;
    const table = candidate.closest<HTMLElement>(".oc-register-table");
    const region = table?.closest<HTMLElement>("section, [role='region']") ?? null;
    if (openerRef.current !== null && isSameTableRow(openerRef.current, candidate)) {
      openerTableRef.current ??= table;
      openerRegionRef.current ??= region;
      return;
    }
    openerRef.current = candidate;
    openerTableRef.current = table;
    openerRegionRef.current = region;
  }, []);

  // Capture the opening control synchronously before child `<Drawer>`'s effect opens the native
  // popover host and moves focus to `<h2>`. Never mutate `wasOpenRef` during render; reject
  // elements inside any `<dialog>` (the peek itself or a closing sibling `FormDrawer`/`InfoDrawer`),
  // transient `[role="menu"]` / `[role="listbox"]` popups, and non-interactive containers such as
  // `<table tabindex="-1">` (which WebKit focuses on mouse click instead of the clicked row link).
  if (effectiveOpen && !wasOpenRef.current && typeof document !== "undefined") {
    if (pendingRestoreRef.current) {
      astryxTriggerRef.current ??= openerRef.current;
      openerRef.current = null;
      openerTableRef.current = null;
      openerRegionRef.current = null;
    }
    openerLocationRef.current = readCurrentViewLocation();
    openerHeadingRef.current = findMainHeading();
    const active = document.activeElement;
    if (
      !pendingRestoreRef.current
      && astryxTriggerRef.current === null
      && active instanceof HTMLElement
      && active !== document.body
      && active !== document.documentElement
      && !dialogElRef.current?.contains(active)
    ) {
      astryxTriggerRef.current = active;
    }
    if (
      openerRef.current === null
      && active instanceof HTMLElement
      && active !== document.body
      && active !== document.documentElement
      && !active.closest(TRANSIENT_OPENER_SELECTOR)
      && isInteractiveOpener(active)
    ) {
      openerRef.current = active;
      const table = active.closest<HTMLElement>(".oc-register-table");
      openerTableRef.current = table;
      openerRegionRef.current = table?.closest<HTMLElement>("section, [role='region']") ?? null;
    }
  }

  // Record the exact `document.activeElement` right before child `<Drawer>`'s `useEffect` opens the
  // native popover host and snapshots its internal `triggerElementRef` (after any closing menu's
  // layout effect settles), while keeping the earlier trigger if the drawer reopened mid-exit.
  // When closing (`effectiveOpen: true -> false`), record any interactive control the user focused
  // outside the non-modal peek (e.g. a filter input) before `<Drawer>`'s `hidePopover()` runs so
  // Astryx's synchronous trigger focus cannot steal focus away from it.
  useLayoutEffect(() => {
    if (typeof document === "undefined") return;
    if (!effectiveOpen) {
      if (wasOpenRef.current) {
        const dialog = dialogElRef.current;
        const active = document.activeElement;
        externalFocusBeforeCloseRef.current =
          active instanceof HTMLElement
          && active !== document.body
          && active !== document.documentElement
          && !dialog?.contains(active)
          && !active.closest(TRANSIENT_OPENER_SELECTOR)
          && isInteractiveOpener(active)
            ? active
            : null;
      }
      return;
    }
    externalFocusBeforeCloseRef.current = null;
    if (pendingRestoreRef.current) return;
    openerLocationRef.current ??= readCurrentViewLocation();
    if (!openerHeadingRef.current?.isConnected) {
      openerHeadingRef.current = findMainHeading();
    }
    const dialog = dialogElRef.current;
    if (isDialogElementOpen(dialog)) return;
    const active = document.activeElement;
    if (active === document.body || active === document.documentElement || !(active instanceof HTMLElement)) {
      astryxTriggerRef.current = null;
      return;
    }
    if (dialog?.contains(active)) return;
    astryxTriggerRef.current = active;
    if (
      openerRef.current === null
      && !active.closest(TRANSIENT_OPENER_SELECTOR)
      && isInteractiveOpener(active)
    ) {
      openerRef.current = active;
      const table = active.closest<HTMLElement>(".oc-register-table");
      openerTableRef.current = table;
      openerRegionRef.current = table?.closest<HTMLElement>("section, [role='region']") ?? null;
    }
  }, [effectiveOpen]);

  // Capture external user focus on direct unmount while open (hosts without `OverlayPresence`).
  useLayoutEffect(() => () => {
    if (!wasOpenRef.current || typeof document === "undefined") return;
    const dialog = dialogElRef.current;
    const active = document.activeElement;
    if (
      active instanceof HTMLElement
      && active !== document.body
      && active !== document.documentElement
      && !dialog?.contains(active)
      && !active.closest(TRANSIENT_OPENER_SELECTOR)
      && isInteractiveOpener(active)
    ) {
      externalFocusBeforeCloseRef.current = active;
    }
  }, []);

  const restore = useCallback(() => {
    if (mountedRef.current && wasOpenRef.current) return;
    // Applies after this call has moved focus: a state update never renders synchronously here.
    setIsTrapOn(false);
    pendingRestoreRef.current = false;
    const opener = openerRef.current;
    const astryxTrigger = astryxTriggerRef.current;
    const openerTable = openerTableRef.current;
    const openerRegion = openerRegionRef.current;
    const openerLocation = openerLocationRef.current;
    const openerHeading = openerHeadingRef.current;
    const externalFocusBeforeClose = externalFocusBeforeCloseRef.current;
    const dialog = dialogElRef.current ?? headingElRef.current?.closest<HTMLDialogElement>("dialog") ?? null;
    openerRef.current = null;
    astryxTriggerRef.current = null;
    openerTableRef.current = null;
    openerRegionRef.current = null;
    openerLocationRef.current = null;
    openerHeadingRef.current = null;
    externalFocusBeforeCloseRef.current = null;
    if (!mountedRef.current || !dialog?.isConnected) {
      dialogElRef.current = null;
    }
    if (typeof document === "undefined") return;
    // Never steal focus from a modal FormDrawer/Dialog or another newly focused interactive control
    // (e.g. Peek -> FormDrawer -> Peek, Peek -> HandoffExportPanel, or a user-focused filter control).
    if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return;
    const active = document.activeElement;
    const focusIsOrphaned =
      !active
      || active === document.body
      || active === document.documentElement
      || !active.isConnected
      || Boolean(dialog?.contains(active));
    const main = findMainContainer();
    const sameView = isStillOnSameView(openerLocation, openerHeading, mountedRef.current, main);
    if (sameView && isUsableFallbackTarget(externalFocusBeforeClose)) {
      if (active === externalFocusBeforeClose) return;
      if (focusIsOrphaned || active === astryxTrigger || active === opener) {
        focusRestoredTarget(externalFocusBeforeClose);
      }
      return;
    }
    if (opener?.isConnected && active === opener) {
      if (!isElementVisible(opener)) {
        opener.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
      return;
    }
    // Astryx's `Drawer` captures its internal trigger once when opening the native popover host and
    // focuses it synchronously on close — even after stepping rows (`J`/`K`, Previous/Next, clicking
    // another row), a mid-exit reopen, or a WebKit mouse click that focused `<table tabindex="-1">`.
    // Override only that exact stale trigger so programmatic caller focus is never stolen.
    const focusIsStaleAstryxTrigger =
      astryxTrigger !== null && active === astryxTrigger && astryxTrigger !== opener;
    if (!focusIsOrphaned && !focusIsStaleAstryxTrigger) return;
    if (opener?.isConnected) {
      focusRestoredTarget(opener);
      return;
    }
    // When the opener is null (e.g. deep-linked missing/off-page record) or disconnected (filtered
    // away, deleted, retired, or withdrawn), fall back only while still on the same register view
    // and pathname — never after "Open full record" or cross-view navigation.
    if (!sameView) return;
    const fallbackTarget = findFallbackFocusTarget(openerTable, openerRegion, main);
    if (fallbackTarget) {
      focusFallbackTarget(fallbackTarget);
    }
  }, []);

  // StrictMode-safe mount/unmount guard: React `<StrictMode>` remounts synchronously before
  // microtasks run, resetting `mountedRef.current = true` so the simulated unmount never steals
  // focus or clears `openerRef`. Real unmounts while open execute `restore()`.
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

  // Handle mounted `isOpen: true -> false` transitions and update `wasOpenRef` strictly after commit.
  // Wait for Astryx's closing transition to finish closing the `<dialog>` so Astryx's own hide cleanup
  // never overrides restored focus.
  useEffect(() => {
    const wasOpen = wasOpenRef.current;
    wasOpenRef.current = effectiveOpen;
    if (effectiveOpen) {
      pendingRestoreRef.current = false;
      return;
    }
    if (!wasOpen) return;

    const dialog = dialogElRef.current;
    if (dialog && isDialogElementOpen(dialog)) {
      pendingRestoreRef.current = true;
      return watchDialogClose(dialog, () => {
        queueMicrotask(restore);
      });
    }

    queueMicrotask(restore);
  }, [effectiveOpen, restore]);

  // When a modal overlay (e.g. FormDrawer opened from this peek) finishes its closing transition
  // while this peek is reopening, the peek was inert during the modal's exit so native autofocus
  // could not land on `<h2>` (and Astryx's closing drawer may restore focus outside this peek).
  // Watch any open modal `<dialog>` (whether it closes via `close` or unmounts directly) and focus
  // this peek's heading once no open modal remains.
  useEffect(() => {
    if (!effectiveOpen) return;
    let cancelled = false;
    const cleanups: Array<() => void> = [];
    const frames = new Set<number>();

    const hasOtherOpenModal = () =>
      Array.from(document.querySelectorAll<HTMLDialogElement>('dialog[aria-modal="true"][open]'))
        .some((candidate) => candidate !== dialogElRef.current);

    const focusHeadingIfReady = (fromClosingModal: boolean) => {
      if (cancelled || !mountedRef.current || !wasOpenRef.current) return;
      if (hasOtherOpenModal()) return;
      const dialog = dialogElRef.current;
      const active = document.activeElement;
      if (dialog?.contains(active)) return;
      const activeDialog = active instanceof Element ? active.closest<HTMLDialogElement>("dialog") : null;
      const focusIsOrphaned =
        !active
        || active === document.body
        || active === document.documentElement
        || !active.isConnected
        || (activeDialog !== null && activeDialog !== dialog && !isDialogElementOpen(activeDialog));
      if (!fromClosingModal && !focusIsOrphaned) return;
      const target =
        headingElRef.current
        ?? dialog?.querySelector<HTMLElement>("h1, h2, h3, [role='heading']")
        ?? dialog;
      if (!target || !target.isConnected) return;
      if (target.tabIndex < 0 && !target.hasAttribute("tabindex")) {
        target.tabIndex = -1;
      }
      target.focus({ preventScroll: true });
    };

    const scheduleFocusCheck = (fromClosingModal: boolean) => {
      queueMicrotask(() => {
        focusHeadingIfReady(fromClosingModal);
        if (cancelled) return;
        const frame1 = window.requestAnimationFrame(() => {
          frames.delete(frame1);
          raiseToastViewport();
          focusHeadingIfReady(fromClosingModal);
          if (cancelled) return;
          const frame2 = window.requestAnimationFrame(() => {
            frames.delete(frame2);
            focusHeadingIfReady(fromClosingModal);
          });
          frames.add(frame2);
        });
        frames.add(frame1);
      });
    };

    let watchedAnyModal = false;
    for (const modal of document.querySelectorAll<HTMLDialogElement>('dialog[aria-modal="true"][open]')) {
      if (modal !== dialogElRef.current) {
        watchedAnyModal = true;
        cleanups.push(watchDialogClose(modal, () => scheduleFocusCheck(true)));
      }
    }
    if (!watchedAnyModal) {
      scheduleFocusCheck(false);
    }

    const onModalClose = (event: Event) => {
      if (!(event.target instanceof HTMLDialogElement) || event.target === dialogElRef.current) return;
      scheduleFocusCheck(false);
    };
    document.addEventListener("close", onModalClose, true);

    return () => {
      cancelled = true;
      for (const frame of frames) window.cancelAnimationFrame(frame);
      frames.clear();
      document.removeEventListener("close", onModalClose, true);
      for (const cleanup of cleanups) cleanup();
    };
  }, [effectiveOpen]);

  // Keep the return-focus target aligned with the register's current row (`aria-current="true"`):
  // recovers from WebKit mouse clicks (which leave `activeElement` on `body` or `<table tabindex="-1">`),
  // row `MoreMenu` opens, async register loads, and stepping to another row via `J`/`K`, Previous/Next,
  // or clicking another row behind the non-modal peek.
  useEffect(() => {
    if (!effectiveOpen) return;
    syncCurrentRowOpener();
  });

  useEffect(() => {
    if (!effectiveOpen || isBusy || (!onPrevious && !onNext)) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isEditableTarget(event.target, event.isComposing)) return;
      if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return;
      if (hasOpenMenuOrListbox()) return;
      if (event.target instanceof Element && event.target.closest(MENU_OR_LISTBOX_SELECTOR) !== null) return;
      if (event.key.toUpperCase() === shortcuts.next.text && onNext) {
        event.preventDefault();
        onNext();
      } else if (event.key.toUpperCase() === shortcuts.previous.text && onPrevious) {
        event.preventDefault();
        onPrevious();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isBusy, effectiveOpen, onNext, onPrevious]);

  const close = (open: boolean) => {
    if (!open && !isBusy && effectiveOpen) {
      syncCurrentRowOpener();
      onClose();
    }
  };
  // A press on a quiet spot of the page beside the peek closes it; a covering peek has no page beside it.
  useCloseOnOutsidePress(effectiveOpen && !isBusy && !compact && !inPane, dialogElRef, () => close(false));
  // Set native `autofocus` on DrawerHeader's heading (`<h2>`) before `Drawer`'s non-modal
  // `showPopover()` runs so focus lands on the heading directly (not an inner span or close button
  // whose tooltip would absorb the next Escape keypress).
  const focusTitleRef = useCallback((el: HTMLSpanElement | null) => {
    const heading = el?.closest<HTMLElement>("h1, h2, h3, [role='heading']") ?? null;
    headingElRef.current = heading;
    const dialog = heading?.closest<HTMLDialogElement>("dialog") ?? null;
    dialogElRef.current = dialog;
    syncDrawerDialog(dialog);
    if (heading) {
      heading.tabIndex = -1;
      heading.setAttribute("autofocus", "");
      heading.setAttribute("data-autofocus", "");
    }
  }, [syncDrawerDialog]);

  useEffect(() => {
    if (!effectiveOpen) {
      prevFocusKeyRef.current = undefined;
      return;
    }
    if (focusKey == null) return;
    const previous = prevFocusKeyRef.current;
    prevFocusKeyRef.current = focusKey;
    if (previous == null || previous === focusKey) return;
    const frame = requestAnimationFrame(() => {
      headingElRef.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [effectiveOpen, focusKey]);

  const titleBody = retained.titleContent ?? retained.title;
  const titleNode = retained.mark ? <Mark {...retained.mark} size="lg" inline>{titleBody}</Mark> : titleBody;
  // The header's second line: the status mark, then the reference or kind line, on one row that wraps.
  const metaNode = retained.status || retained.subtitle ? (
    <span className="oc-panel-meta">
      {retained.status}
      {retained.subtitle && <span className="oc-panel-meta-text">{retained.subtitle}</span>}
    </span>
  ) : undefined;
  const navButtons = showNav ? (
    <>
      <ShortcutTooltip label={t("shell.peekPrevious")} keys={shortcuts.previous.text}>
        <IconButton
          label={t("shell.peekPrevious")}
          variant="ghost"
          icon={<Icon icon="arrowUp" size="sm" color="inherit" />}
          isDisabled={!onPrevious || isBusy || !effectiveOpen}
          onClick={() => onPrevious?.()}
        />
      </ShortcutTooltip>
      <ShortcutTooltip label={t("shell.peekNext")} keys={shortcuts.next.text}>
        <IconButton
          label={t("shell.peekNext")}
          variant="ghost"
          icon={<Icon icon="arrowDown" size="sm" color="inherit" />}
          isDisabled={!onNext || isBusy || !effectiveOpen}
          onClick={() => onNext?.()}
        />
      </ShortcutTooltip>
    </>
  ) : null;
  const closeButton = !isBusy && !inPane ? (
    <ShortcutTooltip label={t("shell.peekClose")} keys={shortcuts.close.text}>
      <IconButton
        label={t("shell.peekClose")}
        data-peek-close=""
        variant="ghost"
        icon={<Icon icon="close" size="sm" color="inherit" />}
        onClick={() => close(false)}
      />
    </ShortcutTooltip>
  ) : null;
  const endContent = showNav || activeHeaderEndContent || closeButton ? (
    <HStack gap={1} vAlign="center">
      {navButtons}
      {activeHeaderEndContent}
      {closeButton}
    </HStack>
  ) : undefined;
  const header = inPane ? (
    <LayoutHeader hasDivider={false} padding={0}>
      <VStack gap={1} className="oc-peek-header-stacked">
        <HStack gap={2} justify="between" vAlign="center">
          <BackLink
            isFlush
            label={pane.backLabel}
            aria-label={commonText("dialog.backTo", { label: pane.backLabel })}
            isDisabled={isBusy}
            onClick={() => close(false)}
          />
          {endContent}
        </HStack>
        <VStack gap={1} className="oc-peek-header-title">
          <Heading level={2}>
            <span ref={focusTitleRef}>{titleNode}</span>
          </Heading>
          {metaNode && (
            <Text type="supporting" color="secondary">
              {metaNode}
            </Text>
          )}
        </VStack>
      </VStack>
    </LayoutHeader>
  ) : stackHeaderControls ? (
    <LayoutHeader hasDivider={false} padding={0}>
      <VStack gap={1} className="oc-peek-header-stacked">
        <HStack gap={2} justify="between" vAlign="center">
          {showNav ? (
            <HStack gap={1} vAlign="center">
              {navButtons}
            </HStack>
          ) : (
            <span />
          )}
          <HStack gap={1} vAlign="center">
            {activeHeaderEndContent}
            {closeButton}
          </HStack>
        </HStack>
        <VStack gap={1} className="oc-peek-header-title">
          <Heading level={2}>
            <span ref={focusTitleRef}>{titleNode}</span>
          </Heading>
          {metaNode && (
            <Text type="supporting" color="secondary">
              {metaNode}
            </Text>
          )}
        </VStack>
      </VStack>
    </LayoutHeader>
  ) : (
    <DrawerHeader
      title={<span ref={focusTitleRef}>{titleNode}</span>}
      subtitle={metaNode}
      endContent={endContent}
      hasDivider={false}
    />
  );

  const drawerNode = (
    <Drawer
      isOpen={effectiveOpen}
      onOpenChange={close}
      label={retained.title}
      side="end"
      width={inPane ? paneBox.width : compact ? "100%" : retained.size === "wide" ? WIDE_PEEK_WIDTH : undefined}
      className={inPane ? "oc-panel oc-panel-read oc-peek-in-pane" : "oc-panel oc-panel-read"}
      padding={inPane ? 6 : undefined}
      style={inPane ? { insetBlockStart: paneBox.top, insetInlineEnd: paneBox.right, blockSize: paneBox.height } : undefined}
      hasScrim={false}
      purpose="info"
      experimental={{ isFullWidthOnMobile: true }}
    >
      <OverlayPresenceReset>
        <Layout
          header={header}
          content={(
            <LayoutContent ref={setBodyScrollEl} className="oc-scroll-region oc-overlay-body">
              <VStack
                ref={setBodyEl}
                gap={4}
                className={retained.wholeTimes ? "oc-drawer-content oc-peek-blocks oc-whole-times" : "oc-drawer-content oc-peek-blocks"}
              >
                <PanelSurfaceContext.Provider value="root">{retained.children}</PanelSurfaceContext.Provider>
              </VStack>
            </LayoutContent>
          )}
          footer={retained.footer ? (
            <LayoutFooter hasDivider={false}>
              <OverlayFooterActions foldBelowNarrow moreLabel={commonText("dialog.otherActionsFor", { title: retained.title })}>{retained.footer}</OverlayFooterActions>
            </LayoutFooter>
          ) : undefined}
        />
        <CoveringPeekFocusTrap isActive={isTrapOn} isCovering={compact || inPane} dialogRef={dialogElRef} />
      </OverlayPresenceReset>
    </Drawer>
  );

  const portalTarget = getOverlayPortalContainer();
  return portalTarget ? createPortal(drawerNode, portalTarget) : drawerNode;
}
