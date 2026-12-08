import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useRef, type ReactNode, type RefObject } from "react";
import { Actions } from "../layout/Actions";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import "../ui.css";
import { useRestoreOverlayFocus } from "./useRestoreOverlayFocus";

/**
 * Non-modal read-only side peek (LAYOUT-SPEC §2, §3 and Q5, DESIGN 1.1):
 * renders `Drawer hasScrim={false}` so the list behind is never dimmed, stacks child `PeekBlock`s
 * at `gap={4}` with a divider between blocks ([T:incident-console:426, 478-481]), and pins an
 * end-aligned `Actions` footer when `footer` is passed.
 */
export function InfoDrawer({ title, mark, subtitle, isOpen, onClose, isBusy = false, wholeTimes = false, footer, returnFocusFallbackRef, children }: {
  title: string;
  /** The framework or connector the panel is about: its mark is drawn before the title. */
  mark?: MarkRef;
  subtitle?: string;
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
  const close = (open: boolean) => { if (!open && !isBusy) onClose(); };
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  useRestoreOverlayFocus(isOpen, returnFocusFallbackRef, dialogElRef);
  // Set native `autofocus` on DrawerHeader's heading (`<h2>`) before Drawer's non-modal
  // `showPopover()` runs so focus lands on the heading instead of the close button whose tooltip
  // would absorb the next Escape keypress.
  const focusTitleRef = useCallback((el: HTMLSpanElement | null) => {
    const heading = el?.closest<HTMLElement>("h1, h2, h3, [role='heading']");
    dialogElRef.current = heading?.closest<HTMLDialogElement>("dialog") ?? null;
    if (heading) {
      heading.tabIndex = -1;
      heading.setAttribute("autofocus", "");
      heading.setAttribute("data-autofocus", "");
    }
  }, []);
  const titleNode = mark ? <Mark {...mark} size="lg" inline>{title}</Mark> : title;

  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={close}
      label={title}
      side="end"
      hasScrim={false}
      purpose="info"
      experimental={{ isFullWidthOnMobile: true }}
    >
      <Layout
        header={(
          <DrawerHeader
            title={<span ref={focusTitleRef}>{titleNode}</span>}
            subtitle={subtitle}
            hasDivider
            onOpenChange={close}
          />
        )}
        content={(
          <LayoutContent>
            <VStack
              gap={4}
              className={wholeTimes ? "oc-drawer-content oc-peek-blocks oc-whole-times" : "oc-drawer-content oc-peek-blocks"}
            >
              {children}
            </VStack>
          </LayoutContent>
        )}
        footer={footer ? (
          <LayoutFooter hasDivider>
            <Actions align="end">{footer}</Actions>
          </LayoutFooter>
        ) : undefined}
      />
    </Drawer>
  );
}
