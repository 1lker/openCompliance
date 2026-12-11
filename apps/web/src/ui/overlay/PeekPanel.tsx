import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Layout, LayoutContent, LayoutFooter, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useIsNarrow } from "../breakpoints";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import "../ui.css";
import { useFocusableScrollRegion } from "../useFocusableScrollRegion";
import {
  ACTIVE_MODAL_SELECTOR,
  getOverlayPortalContainer,
  hasOpenMenuOrListbox,
  isDialogElementOpen,
  OverlayPresenceReset,
  raiseToastViewport,
  useDrawerClosingState,
  useDrawerPresenceSync,
  useOverlayPresence,
  useRetainedWhileOpen,
  watchDialogClose,
} from "./OverlayPresence";
import { OverlayFooterActions } from "./OverlayFooterActions";
import { WIDE_DRAWER_MIN_WIDTH_REM } from "./widths";

const MENU_OR_LISTBOX_SELECTOR =
  '[role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';
const TRANSIENT_OPENER_SELECTOR = `dialog, [popover], ${MENU_OR_LISTBOX_SELECTOR}`;
const INTERACTIVE_OPENER_SELECTOR =
  'a[href], button, summary, input, select, textarea, [role="button"], [role="link"]';
const CURRENT_ROW_OPENER_SELECTOR =
  '.oc-register-table [aria-current="true"]:not(.oc-row-trigger)';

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

function isEditableTarget(target: EventTarget | null, isComposing = false) {
  if (isComposing) return true;
  if (!(target instanceof Element)) return false;
  if (target instanceof HTMLElement && target.isContentEditable) return true;
  return target.closest(
    'input, textarea, select, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"], [role="textbox"], [role="searchbox"], [role="combobox"]',
  ) !== null;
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
  /** Panel width: record peeks default to `wide` (`max(50%, 40rem)`); below 640 px every panel fills the width. */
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
  /** End-aligned footer actions (such as `Open full record` or `Open connection`). No footer shows when absent. */
  footer?: ReactNode;
  /** Optional record identifier; when it changes while the peek stays open, focus moves back to the drawer heading. */
  focusKey?: string | number | null;
  children: ReactNode;
};

/**
 * Non-modal side peek over a list (DESIGN.md 1.1, 1.3 and 1.5, LAYOUT-SPEC §2 and §3):
 * slides in from the end edge with `hasScrim={false}`, stacks `PeekBlock`s at `gap={4}` with dividers,
 * supports `Escape` to close, `K`/`J` stepping, opener focus restoration, retained closing content, and
 * full width below 640 px.
 */
export function PeekPanel({
  title,
  titleContent,
  mark,
  subtitle,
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
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const narrow = useIsNarrow();
  const headingElRef = useRef<HTMLElement | null>(null);
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const prevFocusKeyRef = useRef<string | number | null | undefined>(undefined);
  const mountedRef = useRef(false);
  const wasOpenRef = useRef(false);
  const pendingRestoreRef = useRef(false);
  const astryxTriggerRef = useRef<HTMLElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const openerTableRef = useRef<HTMLElement | null>(null);
  const syncDrawerDialog = useDrawerPresenceSync(effectiveOpen, presence, dialogElRef);
  const isClosing = useDrawerClosingState(effectiveOpen, dialogElRef);
  const { setScrollEl, setBodyEl } = useFocusableScrollRegion(effectiveOpen);

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    {
      title,
      titleContent,
      mark,
      subtitle,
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

  // Never retain live `headerEndContent` (`MoreMenu` / tooltip triggers) while closing: an open
  // depth-1 tooltip or menu inside an exiting peek stays registered in Astryx's layerStack and
  // intercepts Escape meant for a newly opened sibling modal drawer.
  const activeHeaderEndContent = effectiveOpen ? headerEndContent : undefined;
  const showNav = retained.hasNavigation ?? (retained.hasPrevious || retained.hasNext);
  const stackHeaderControls = narrow && (showNav || retained.hasHeaderEndContent);

  const syncCurrentRowOpener = useCallback(() => {
    const candidate = findCurrentRowOpener();
    if (!candidate) return;
    if (openerRef.current !== null && isSameTableRow(openerRef.current, candidate)) {
      openerTableRef.current ??= candidate.closest<HTMLElement>(".oc-register-table");
      return;
    }
    openerRef.current = candidate;
    openerTableRef.current = candidate.closest<HTMLElement>(".oc-register-table");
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
    }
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
      openerTableRef.current = active.closest<HTMLElement>(".oc-register-table");
    }
  }

  // Record the exact `document.activeElement` right before child `<Drawer>`'s `useEffect` opens the
  // native popover host and snapshots its internal `triggerElementRef` (after any closing menu's
  // layout effect settles), while keeping the earlier trigger if the drawer reopened mid-exit.
  useLayoutEffect(() => {
    if (!effectiveOpen || pendingRestoreRef.current || typeof document === "undefined") return;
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
      openerTableRef.current = active.closest<HTMLElement>(".oc-register-table");
    }
  }, [effectiveOpen]);

  const restore = useCallback(() => {
    if (mountedRef.current && wasOpenRef.current) return;
    pendingRestoreRef.current = false;
    const opener = openerRef.current;
    const astryxTrigger = astryxTriggerRef.current;
    const openerTable = openerTableRef.current;
    const dialog = dialogElRef.current ?? headingElRef.current?.closest<HTMLDialogElement>("dialog") ?? null;
    openerRef.current = null;
    astryxTriggerRef.current = null;
    openerTableRef.current = null;
    if (!mountedRef.current || !dialog?.isConnected) {
      dialogElRef.current = null;
    }
    if (!opener) return;
    // Never steal focus from a modal FormDrawer/Dialog or another newly focused interactive control
    // (e.g. Peek -> FormDrawer -> Peek, Peek -> HandoffExportPanel, or clicking a link outside).
    if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return;
    const active = document.activeElement;
    const focusIsOrphaned =
      !active
      || active === document.body
      || active === document.documentElement
      || !active.isConnected
      || Boolean(dialog?.contains(active));
    // Astryx's `Drawer` captures its internal trigger once when opening the native popover host and
    // focuses it synchronously on close — even after stepping rows (`J`/`K`, Previous/Next, clicking
    // another row), a mid-exit reopen, or a WebKit mouse click that focused `<table tabindex="-1">`.
    // Override only that exact stale trigger so programmatic caller focus is never stolen.
    const focusIsStaleAstryxTrigger =
      astryxTrigger !== null && active === astryxTrigger && astryxTrigger !== opener;
    if (!focusIsOrphaned && !focusIsStaleAstryxTrigger) return;
    if (opener.isConnected) {
      focusRestoredTarget(opener);
      return;
    }
    // If the opened row was deleted, retired, or withdrawn while the peek was open, keep focus in
    // the same register by moving to its first remaining row link (DESIGN.md §1.5); if the register
    // itself unmounted (e.g. Open full record), leave focus alone.
    if (openerTable?.isConnected) {
      const fallbackRowLink = openerTable.querySelector<HTMLElement>("tbody a[href]");
      if (fallbackRowLink && !fallbackRowLink.closest("dialog")) {
        focusRestoredTarget(fallbackRowLink);
      }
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
      if ((event.key === "j" || event.key === "J") && onNext) {
        event.preventDefault();
        onNext();
      } else if ((event.key === "k" || event.key === "K") && onPrevious) {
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
  const navButtons = showNav ? (
    <>
      <IconButton
        label="Previous"
        tooltip={effectiveOpen ? "Previous (K)" : undefined}
        variant="ghost"
        icon={<Icon icon="arrowUp" size="sm" color="inherit" />}
        isDisabled={!onPrevious || isBusy || !effectiveOpen}
        onClick={() => onPrevious?.()}
      />
      <IconButton
        label="Next"
        tooltip={effectiveOpen ? "Next (J)" : undefined}
        variant="ghost"
        icon={<Icon icon="arrowDown" size="sm" color="inherit" />}
        isDisabled={!onNext || isBusy || !effectiveOpen}
        onClick={() => onNext?.()}
      />
    </>
  ) : null;
  const endContent = showNav || activeHeaderEndContent ? (
    <HStack gap={1} vAlign="center">
      {navButtons}
      {activeHeaderEndContent}
    </HStack>
  ) : undefined;
  const header = stackHeaderControls ? (
    <LayoutHeader hasDivider padding={0}>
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
            {!isBusy && (
              <IconButton
                label="Close"
                variant="ghost"
                icon={<Icon icon="close" size="sm" color="inherit" />}
                onClick={() => close(false)}
              />
            )}
          </HStack>
        </HStack>
        <VStack gap={1} className="oc-peek-header-title">
          <Heading level={2}>
            <span ref={focusTitleRef}>{titleNode}</span>
          </Heading>
          {retained.subtitle && (
            <Text type="supporting" color="secondary">
              {retained.subtitle}
            </Text>
          )}
        </VStack>
      </VStack>
    </LayoutHeader>
  ) : (
    <DrawerHeader
      title={<span ref={focusTitleRef}>{titleNode}</span>}
      subtitle={retained.subtitle}
      endContent={endContent}
      hasDivider
      onOpenChange={isBusy ? undefined : close}
    />
  );

  const drawerNode = (
    <Drawer
      isOpen={effectiveOpen}
      onOpenChange={close}
      label={retained.title}
      side="end"
      width={retained.size === "wide" ? `max(50%, ${WIDE_DRAWER_MIN_WIDTH_REM}rem)` : undefined}
      hasScrim={false}
      purpose="info"
      experimental={{ isFullWidthOnMobile: true }}
    >
      <OverlayPresenceReset>
        <Layout
          header={header}
          content={(
            <LayoutContent ref={setScrollEl} className="oc-scroll-region">
              <VStack
                ref={setBodyEl}
                gap={4}
                className={retained.wholeTimes ? "oc-drawer-content oc-peek-blocks oc-whole-times" : "oc-drawer-content oc-peek-blocks"}
              >
                {retained.children}
              </VStack>
            </LayoutContent>
          )}
          footer={retained.footer ? (
            <LayoutFooter hasDivider>
              <OverlayFooterActions>{retained.footer}</OverlayFooterActions>
            </LayoutFooter>
          ) : undefined}
        />
      </OverlayPresenceReset>
    </Drawer>
  );

  const portalTarget = getOverlayPortalContainer();
  return portalTarget ? createPortal(drawerNode, portalTarget) : drawerNode;
}
