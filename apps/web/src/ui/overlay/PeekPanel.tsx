import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Layout, LayoutContent, LayoutFooter, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { Actions } from "../layout/Actions";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import "../ui.css";

const MENU_OR_LISTBOX_SELECTOR =
  '[role="menu"], [role="menubar"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], [role="listbox"], [role="option"]';
const TRANSIENT_OPENER_SELECTOR = `dialog, [popover], ${MENU_OR_LISTBOX_SELECTOR}`;
const EXPANDED_POPUP_TRIGGER_SELECTOR =
  '[aria-expanded="true"][aria-haspopup="menu"], [aria-expanded="true"][aria-haspopup="listbox"], [aria-expanded="true"][role="combobox"]';

function isEditableTarget(target: EventTarget | null, isComposing = false) {
  if (isComposing) return true;
  if (!(target instanceof Element)) return false;
  if (target instanceof HTMLElement && target.isContentEditable) return true;
  return target.closest(
    'input, textarea, select, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"], [role="textbox"], [role="searchbox"], [role="combobox"]',
  ) !== null;
}

function isOpenMenuOrListboxElement(element: Element): boolean {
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

function hasOpenMenuOrListbox(): boolean {
  if (document.querySelector(EXPANDED_POPUP_TRIGGER_SELECTOR) !== null) return true;
  for (const popup of document.querySelectorAll('[role="menu"], [role="listbox"]')) {
    if (isOpenMenuOrListboxElement(popup)) return true;
  }
  return false;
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
 * supports `Escape` to close, `K`/`J` stepping, opener focus restoration, and full width below 640 px.
 */
export function PeekPanel({
  title,
  titleContent,
  mark,
  subtitle,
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
  const narrow = useIsNarrow();
  const showNav = hasNavigation ?? (onPrevious !== undefined || onNext !== undefined);
  const stackHeaderControls = narrow && (showNav || Boolean(headerEndContent));
  const headingElRef = useRef<HTMLElement | null>(null);
  const dialogElRef = useRef<HTMLDialogElement | null>(null);
  const prevFocusKeyRef = useRef<string | number | null | undefined>(undefined);
  const mountedRef = useRef(false);
  const wasOpenRef = useRef(false);
  const openerRef = useRef<HTMLElement | null>(null);
  const openerTableRef = useRef<HTMLElement | null>(null);

  const captureCurrentRowOpener = useCallback(() => {
    if (openerRef.current !== null || typeof document === "undefined") return;
    const candidate = document.querySelector<HTMLElement>(
      '.oc-register-table [aria-current="true"]:not(.oc-row-trigger)',
    );
    if (candidate && !candidate.closest("dialog")) {
      openerRef.current = candidate;
      openerTableRef.current = candidate.closest<HTMLElement>(".oc-register-table");
    }
  }, []);

  // Capture the opening control synchronously before child `<Drawer>`'s layout effect runs
  // `showPopover()` and moves focus to `<h2>`. Never mutate `wasOpenRef` during render; reject
  // elements inside any `<dialog>` (the peek itself or a closing sibling `FormDrawer`/`InfoDrawer`)
  // or transient `[role="menu"]` / `[role="listbox"]` popups (e.g. a row `MoreMenu` item).
  if (isOpen && !wasOpenRef.current && openerRef.current === null && typeof document !== "undefined") {
    const active = document.activeElement;
    if (
      active instanceof HTMLElement
      && active !== document.body
      && active !== document.documentElement
      && !active.closest(TRANSIENT_OPENER_SELECTOR)
    ) {
      openerRef.current = active;
      openerTableRef.current = active.closest<HTMLElement>(".oc-register-table");
    }
  }

  const restore = useCallback(() => {
    if (mountedRef.current && wasOpenRef.current) return;
    const opener = openerRef.current;
    const openerTable = openerTableRef.current;
    const dialog = dialogElRef.current ?? headingElRef.current?.closest<HTMLDialogElement>("dialog") ?? null;
    openerRef.current = null;
    openerTableRef.current = null;
    if (!mountedRef.current || !dialog?.isConnected) {
      dialogElRef.current = null;
    }
    if (!opener) return;
    // Never steal focus from a modal FormDrawer/Dialog or another newly focused interactive control
    // (e.g. Peek -> FormDrawer -> Peek, Peek -> HandoffExportPanel, or clicking a link outside).
    if (document.querySelector('dialog[aria-modal="true"][open]')) return;
    const active = document.activeElement;
    const focusIsOrphaned =
      !active
      || active === document.body
      || active === document.documentElement
      || Boolean(dialog?.contains(active));
    if (!focusIsOrphaned) return;
    if (opener.isConnected) {
      opener.focus({ preventScroll: true });
      return;
    }
    // If the opened row was deleted, retired, or withdrawn while the peek was open, keep focus in
    // the same register by moving to its first remaining row link (DESIGN.md §1.5); if the register
    // itself unmounted (e.g. Open full record), leave focus alone.
    if (openerTable?.isConnected) {
      const fallbackRowLink = openerTable.querySelector<HTMLElement>("tbody a[href]");
      if (fallbackRowLink && !fallbackRowLink.closest("dialog")) {
        fallbackRowLink.focus({ preventScroll: true });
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
      if (wasOpenRef.current) {
        queueMicrotask(() => {
          if (!mountedRef.current) restore();
        });
      }
    };
  }, [restore]);

  // Handle mounted `isOpen: true -> false` transitions and update `wasOpenRef` strictly after commit.
  useEffect(() => {
    if (!isOpen && wasOpenRef.current) {
      queueMicrotask(restore);
    }
    wasOpenRef.current = isOpen;
  }, [isOpen, restore]);

  // WebKit mouse clicks leave `activeElement` on `document.body`, row `MoreMenu` items unmount on
  // click, returning from a closing sibling drawer leaves focus inside that dialog, and a register
  // may finish loading rows after `PeekPanel` mounted. Recover the active row link once available.
  useEffect(() => {
    if (!isOpen || openerRef.current !== null) return;
    captureCurrentRowOpener();
  });

  useEffect(() => {
    if (!isOpen || isBusy || (!onPrevious && !onNext)) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isEditableTarget(event.target, event.isComposing)) return;
      if (document.querySelector('dialog[aria-modal="true"][open]')) return;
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
  }, [isBusy, isOpen, onNext, onPrevious]);

  const close = (open: boolean) => {
    if (!open && !isBusy) {
      captureCurrentRowOpener();
      onClose();
    }
  };
  // Set native `autofocus` on DrawerHeader's heading (`<h2>`) before `Drawer`'s non-modal
  // `showPopover()` runs so focus lands on the heading directly (not an inner span or close button
  // whose tooltip would absorb the next Escape keypress).
  const focusTitleRef = useCallback((el: HTMLSpanElement | null) => {
    const heading = el?.closest<HTMLElement>("h1, h2, h3, [role='heading']") ?? null;
    headingElRef.current = heading;
    if (heading) {
      dialogElRef.current = heading.closest<HTMLDialogElement>("dialog");
      heading.tabIndex = -1;
      heading.setAttribute("autofocus", "");
      heading.setAttribute("data-autofocus", "");
    }
  }, []);

  useEffect(() => {
    if (!isOpen) {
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
  }, [isOpen, focusKey]);
  const titleBody = titleContent ?? title;
  const titleNode = mark ? <Mark {...mark} size="lg" inline>{titleBody}</Mark> : titleBody;
  const navButtons = showNav ? (
    <>
      <IconButton
        label="Previous"
        tooltip="Previous (K)"
        variant="ghost"
        icon={<Icon icon="arrowUp" size="sm" color="inherit" />}
        isDisabled={!onPrevious || isBusy}
        onClick={() => onPrevious?.()}
      />
      <IconButton
        label="Next"
        tooltip="Next (J)"
        variant="ghost"
        icon={<Icon icon="arrowDown" size="sm" color="inherit" />}
        isDisabled={!onNext || isBusy}
        onClick={() => onNext?.()}
      />
    </>
  ) : null;
  const endContent = showNav || headerEndContent ? (
    <HStack gap={1} vAlign="center">
      {navButtons}
      {headerEndContent}
    </HStack>
  ) : undefined;
  const header = stackHeaderControls ? (
    <LayoutHeader hasDivider className="oc-peek-header-compact">
      <VStack gap={2} className="oc-peek-header-stacked">
        <HStack gap={2} justify="between" vAlign="center">
          {showNav ? (
            <HStack gap={1} vAlign="center">
              {navButtons}
            </HStack>
          ) : (
            <span />
          )}
          <HStack gap={1} vAlign="center">
            {headerEndContent}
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
          {subtitle && (
            <Text type="supporting" color="secondary">
              {subtitle}
            </Text>
          )}
        </VStack>
      </VStack>
    </LayoutHeader>
  ) : (
    <DrawerHeader
      title={<span ref={focusTitleRef}>{titleNode}</span>}
      subtitle={subtitle}
      endContent={endContent}
      hasDivider
      onOpenChange={isBusy ? undefined : close}
    />
  );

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
        header={header}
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
