import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, type ReactNode } from "react";
import { Actions } from "../layout/Actions";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import "../ui.css";

function isEditableTarget(target: EventTarget | null) {
  if (!(target instanceof Element)) return false;
  return target.closest(
    'input, textarea, select, [contenteditable="true"], [contenteditable=""], [role="textbox"], [role="searchbox"], [role="combobox"]',
  ) !== null;
}

export type PeekPanelProps = {
  /** Accessible name and heading of the peek. */
  title: string;
  /** The framework or connector the peek is about: its mark is drawn before the title. */
  mark?: MarkRef;
  /** Optional supporting line under the title (such as `<reference> · <kind>`). */
  subtitle?: ReactNode;
  isOpen: boolean;
  onClose: () => void;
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
 * supports `Escape` to close, `K`/`J` stepping, and full width below 640 px.
 */
export function PeekPanel({
  title,
  mark,
  subtitle,
  isOpen,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  headerEndContent,
  footer,
  focusKey,
  children,
}: PeekPanelProps) {
  const showNav = hasNavigation ?? (onPrevious !== undefined || onNext !== undefined);
  const headingElRef = useRef<HTMLElement | null>(null);
  const prevFocusKeyRef = useRef<string | number | null | undefined>(undefined);

  useEffect(() => {
    if (!isOpen || (!onPrevious && !onNext)) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isEditableTarget(event.target)) return;
      if (document.querySelector('dialog[aria-modal="true"][open]')) return;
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
  }, [isOpen, onNext, onPrevious]);

  const close = (open: boolean) => { if (!open) onClose(); };
  // Set native `autofocus` on DrawerHeader's heading (`<h2>`) before `Drawer`'s non-modal
  // `showPopover()` runs so focus lands on the heading directly (not an inner span or close button
  // whose tooltip would absorb the next Escape keypress).
  const focusTitleRef = useCallback((el: HTMLSpanElement | null) => {
    const heading = el?.closest<HTMLElement>("h1, h2, h3, [role='heading']") ?? null;
    headingElRef.current = heading;
    if (heading) {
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
    if (focusKey === undefined) return;
    const previous = prevFocusKeyRef.current;
    prevFocusKeyRef.current = focusKey;
    if (previous === undefined || previous === focusKey) return;
    const frame = requestAnimationFrame(() => {
      headingElRef.current?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [isOpen, focusKey]);
  const titleNode = mark ? <Mark {...mark} size="lg" inline>{title}</Mark> : title;
  const endContent = showNav || headerEndContent ? (
    <HStack gap={1} vAlign="center">
      {showNav && (
        <>
          <IconButton
            label="Previous"
            tooltip="Previous (K)"
            variant="ghost"
            icon={<Icon icon="arrowUp" size="sm" color="inherit" />}
            isDisabled={!onPrevious}
            onClick={() => onPrevious?.()}
          />
          <IconButton
            label="Next"
            tooltip="Next (J)"
            variant="ghost"
            icon={<Icon icon="arrowDown" size="sm" color="inherit" />}
            isDisabled={!onNext}
            onClick={() => onNext?.()}
          />
        </>
      )}
      {headerEndContent}
    </HStack>
  ) : undefined;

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
            endContent={endContent}
            hasDivider
            onOpenChange={close}
          />
        )}
        content={(
          <LayoutContent>
            <VStack gap={4} className="oc-drawer-content oc-peek-blocks">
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
