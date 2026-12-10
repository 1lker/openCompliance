import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { Actions } from "../layout/Actions";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import "../ui.css";
import {
  getOverlayPortalContainer,
  OverlayPresenceReset,
  raiseToastViewport,
  useDrawerPresenceSync,
  useOverlayPresence,
  useRetainedWhileOpen,
  watchDialogClose,
} from "./OverlayPresence";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";
import { WIDE_DRAWER_MIN_WIDTH_REM } from "./widths";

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
  subtitle?: string;
  /** Panel width: info panels default to `wide` (`max(50%, 40rem)`); below 640 px every panel fills the width. */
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
  const syncDrawerDialog = useDrawerPresenceSync(effectiveOpen, presence, dialogElRef);
  useRestoreOverlayFocus(effectiveOpen, returnFocusFallbackRef, dialogElRef);

  // Keep Astryx's top-layer ToastViewport above this non-modal InfoDrawer both on open and once
  // any sibling closing modal finishes exiting (returning ToastViewport to the document root).
  useEffect(() => {
    if (!effectiveOpen) return;
    let frame = window.requestAnimationFrame(raiseToastViewport);
    const cleanups: Array<() => void> = [];
    for (const modal of document.querySelectorAll<HTMLDialogElement>('dialog[aria-modal="true"][open]')) {
      cleanups.push(watchDialogClose(modal, () => {
        window.cancelAnimationFrame(frame);
        frame = window.requestAnimationFrame(raiseToastViewport);
      }));
    }
    return () => {
      window.cancelAnimationFrame(frame);
      for (const cleanup of cleanups) cleanup();
    };
  }, [effectiveOpen]);

  // Set native `autofocus` on DrawerHeader's heading (`<h2>`) before Drawer's non-modal
  // `showPopover()` runs so focus lands on the heading instead of the close button whose tooltip
  // would absorb the next Escape keypress.
  const focusTitleRef = useCallback((el: HTMLSpanElement | null) => {
    const heading = el?.closest<HTMLElement>("h1, h2, h3, [role='heading']");
    const dialog = heading?.closest<HTMLDialogElement>("dialog") ?? null;
    dialogElRef.current = dialog;
    syncDrawerDialog(dialog);
    if (heading) {
      heading.tabIndex = -1;
      heading.setAttribute("autofocus", "");
      heading.setAttribute("data-autofocus", "");
    }
  }, [syncDrawerDialog]);

  const retained = useRetainedWhileOpen(effectiveOpen, {
    title,
    mark,
    subtitle,
    size,
    wholeTimes,
    footer,
    children,
  });

  const titleNode = retained.mark ? <Mark {...retained.mark} size="lg" inline>{retained.title}</Mark> : retained.title;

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
          header={(
            <DrawerHeader
              title={<span ref={focusTitleRef}>{titleNode}</span>}
              subtitle={retained.subtitle}
              hasDivider
              onOpenChange={close}
            />
          )}
          content={(
            <LayoutContent>
              <VStack
                gap={4}
                className={retained.wholeTimes ? "oc-drawer-content oc-peek-blocks oc-whole-times" : "oc-drawer-content oc-peek-blocks"}
              >
                {retained.children}
              </VStack>
            </LayoutContent>
          )}
          footer={retained.footer ? (
            <LayoutFooter hasDivider>
              <Actions align="end">{retained.footer}</Actions>
            </LayoutFooter>
          ) : undefined}
        />
      </OverlayPresenceReset>
    </Drawer>
  );

  const portalTarget = getOverlayPortalContainer();
  return portalTarget ? createPortal(drawerNode, portalTarget) : drawerNode;
}
