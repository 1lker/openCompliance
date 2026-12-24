import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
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
import { useIsNarrow } from "../breakpoints";
import { CoveringPanelFocusTrap } from "./CoveringPanelFocusTrap";
import { OverlayFooterActions } from "./OverlayFooterActions";
import { useCloseOnOutsidePress } from "./useCloseOnOutsidePress";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";
import { useScrollEdges } from "./useScrollEdges";
import { WIDE_DRAWER_WIDTH } from "./widths";

/**
 * Non-modal read-only side peek (LAYOUT-SPEC §2, §3 and Q5, DESIGN 1.1):
 * renders `Drawer hasScrim={false}` so the list behind is never dimmed, stacks child `PeekBlock`s
 * at `gap={4}` with a divider between blocks ([T:incident-console:426, 478-481]), and pins an
 * end-aligned `Actions` footer when `footer` is passed.
 */
export function InfoDrawer({ title, mark, subtitle, size = "wide", isOpen, onClose, isBusy = false, wholeTimes = false, footer, returnFocusFallbackRef, children }: {
  title: string;
  /** The framework or connector the panel is about: its mark is drawn before the title. */
  mark?: MarkRef;
  /** The line under the title: a short phrase, or one line of facts (`InlineFacts`), such as a reference and its kind. */
  subtitle?: ReactNode;
  /** Panel width: info panels default to `wide` (half the window, from 40rem up to the theme's wide-panel cap); below 640 px every panel fills the width. */
  size?: "default" | "wide";
  isOpen: boolean;
  onClose: () => void;
  /** An action the panel started is running: closing waits until it ends. */
  isBusy?: boolean;
  /** Keeps date/time values inside the drawer unbroken across lines (`oc-whole-times`). */
  wholeTimes?: boolean;
  /** Actions at the end of the footer. No footer shows when absent. */
  footer?: ReactNode;
  /** Fallback element to receive focus when closing if the opener is gone or came from a transient menu. */
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  children: ReactNode;
}) {
  const { isOpen: effectiveOpen, presence } = useOverlayPresence(isOpen);
  const close = (open: boolean) => { if (!open && !isBusy && effectiveOpen) onClose(); };
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const headingElRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const narrow = useIsNarrow();
  // A press on a quiet spot of the page beside the panel closes it; a full-width panel has no page beside it.
  useCloseOnOutsidePress(effectiveOpen && !isBusy && !narrow, dialogElRef, () => close(false));
  const syncDrawerDialog = useDrawerPresenceSync(effectiveOpen, presence, dialogElRef);
  const isClosing = useDrawerClosingState(effectiveOpen, dialogElRef);
  const { setScrollEl, setBodyEl } = useFocusableScrollRegion(effectiveOpen);
  const setBodyScrollEl = useScrollEdges(effectiveOpen, setScrollEl);
  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);
  // The focus trap runs until the line above has returned focus, so its own return never moves focus.
  const [isTrapOn, setIsTrapOn] = useState(effectiveOpen);
  if (effectiveOpen && !isTrapOn) setIsTrapOn(true);
  useEffect(() => {
    if (effectiveOpen || isClosing) return;
    const frame = window.requestAnimationFrame(() => setIsTrapOn(false));
    return () => window.cancelAnimationFrame(frame);
  }, [effectiveOpen, isClosing]);

  // Keep Astryx's top-layer ToastViewport above this non-modal InfoDrawer both on open and once
  // any sibling or child modal finishes exiting, and recover focus to this drawer's heading once
  // a closing modal releases inertness.
  useEffect(() => {
    if (!effectiveOpen) return;
    let cancelled = false;
    const focusHeadingIfOrphaned = () => {
      if (cancelled) return;
      if (document.querySelector('dialog[aria-modal="true"][open]')) return;
      const dialog = dialogElRef.current;
      if (!dialog || !isDialogElementOpen(dialog)) return;
      const active = document.activeElement;
      if (dialog.contains(active)) return;
      const activeDialog = active instanceof Element ? active.closest<HTMLDialogElement>("dialog") : null;
      const focusIsOrphaned =
        !active
        || active === document.body
        || active === document.documentElement
        || !active.isConnected
        || (activeDialog !== null && activeDialog !== dialog && !isDialogElementOpen(activeDialog));
      if (!focusIsOrphaned) return;
      const target = headingElRef.current ?? dialog.querySelector<HTMLElement>("h1, h2, h3, [role='heading']");
      if (!target || !target.isConnected) return;
      if (target.tabIndex < 0 && !target.hasAttribute("tabindex")) target.tabIndex = -1;
      target.focus({ preventScroll: true });
    };
    let frame = window.requestAnimationFrame(raiseToastViewport);
    const scheduleRaiseAndRecover = () => {
      if (cancelled) return;
      window.cancelAnimationFrame(frame);
      frame = window.requestAnimationFrame(() => {
        raiseToastViewport();
        focusHeadingIfOrphaned();
      });
    };
    const cleanups: Array<() => void> = [];
    for (const modal of document.querySelectorAll<HTMLDialogElement>('dialog[aria-modal="true"][open]')) {
      if (modal !== dialogElRef.current) {
        cleanups.push(watchDialogClose(modal, scheduleRaiseAndRecover));
      }
    }
    const onModalClose = (event: Event) => {
      if (!(event.target instanceof HTMLDialogElement) || event.target === dialogElRef.current) return;
      scheduleRaiseAndRecover();
    };
    document.addEventListener("close", onModalClose, true);
    return () => {
      cancelled = true;
      window.cancelAnimationFrame(frame);
      document.removeEventListener("close", onModalClose, true);
      for (const cleanup of cleanups) cleanup();
    };
  }, [effectiveOpen]);

  // If Escape fires while focus is outside this non-modal InfoDrawer (for example while a sibling
  // modal FormDrawer is still mid-exit), close cleanly unless an active modal or popup is open.
  useEffect(() => {
    if (!effectiveOpen || isBusy) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      const dialog = dialogElRef.current;
      if (!dialog || !isDialogElementOpen(dialog)) return;
      if (dialog.contains(document.activeElement)) return;
      if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return;
      if (hasOpenMenuOrListbox()) return;
      event.preventDefault();
      onCloseRef.current();
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [effectiveOpen, isBusy]);

  // Set native `autofocus` on DrawerHeader's heading (`<h2>`) before Drawer's non-modal
  // `showPopover()` runs so focus lands on the heading instead of the close button whose tooltip
  // would absorb the next Escape keypress.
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

  const retained = useRetainedWhileOpen(
    effectiveOpen,
    {
      title,
      mark,
      subtitle,
      size,
      wholeTimes,
      footer,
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

  const titleNode = retained.mark ? <Mark {...retained.mark} size="lg" inline>{retained.title}</Mark> : retained.title;

  const drawerNode = (
    <Drawer
      isOpen={effectiveOpen}
      onOpenChange={close}
      label={retained.title}
      side="end"
      width={retained.size === "wide" ? WIDE_DRAWER_WIDTH : undefined}
      className="oc-panel oc-panel-read"
      hasScrim={false}
      purpose="info"
      experimental={{ isFullWidthOnMobile: true }}
    >
      <OverlayPresenceReset>
        {/* Unlike a peek, this panel gets no room of its own on the page, so it covers part of it at every width. */}
        <CoveringPanelFocusTrap isActive={isTrapOn} isCovering dialogRef={dialogElRef} />
        <Layout
          header={(
            <DrawerHeader
              title={<span ref={focusTitleRef}>{titleNode}</span>}
              subtitle={retained.subtitle}
              hasDivider={false}
              onOpenChange={close}
            />
          )}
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
