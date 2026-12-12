import { AppShell } from "@astryxdesign/core/AppShell";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MobileNavToggle } from "@astryxdesign/core/MobileNav";
import {
  SideNav,
  SideNavCollapseButton,
  SideNavHeading,
  SideNavItem,
  SideNavSection,
  useSideNavCollapse,
  useSideNavRenderMode,
} from "@astryxdesign/core/SideNav";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { TopNav } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import { useIsCompact } from "../breakpoints";
import type { NavIcon } from "../../workspace-nav";
import { RailInnerSidebarProvider, useRailInnerSidebarState } from "./RailInnerSidebarContext";
import "../shell.css";

export type ShellNavItem = {
  key: string;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
};

export type ShellNavGroup = {
  id: string;
  title: string;
  isHeaderHidden?: boolean;
  items: readonly ShellNavItem[];
};

function WorkspaceBrandMark() {
  return (
    <span className="oc-brand-mark" aria-hidden="true">
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
        <path
          d="M3.25 8.5L6.25 11.5L12.75 4.75"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}

function SidebarToggleIcon({ isCollapsed }: { isCollapsed: boolean }) {
  return (
    <svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none">
      <rect x="2" y="2.5" width="12" height="11" rx="2.25" stroke="currentColor" strokeWidth="1.4" />
      <path d="M5.75 2.75V13.25" stroke="currentColor" strokeWidth="1.4" />
      {isCollapsed ? (
        <path
          d="M8.5 6.25L10.25 8L8.5 9.75"
          stroke="currentColor"
          strokeWidth="1.35"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      ) : (
        <path
          d="M10.25 6.25L8.5 8L10.25 9.75"
          stroke="currentColor"
          strokeWidth="1.35"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
    </svg>
  );
}

const railCollapsedKey = "open-compliance.rail-collapsed";

function readRailCollapsed(): boolean {
  try {
    return window.localStorage.getItem(railCollapsedKey) === "true";
  } catch {
    return false;
  }
}

function RailNavScope({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const compactRail = isCollapsed && renderMode !== "drawer" && renderMode !== "drawer-content";
  return (
    <div
      className={className ? `workspace-rail-nav-scope ${className}` : "workspace-rail-nav-scope"}
      data-oc-nav="rail"
      data-rail-collapsed={compactRail ? "true" : undefined}
    >
      {children}
    </div>
  );
}

const RAIL_SKELETON_GROUPS = [
  ["min(68%, 8rem)", "min(54%, 6.5rem)"],
  ["min(64%, 7.5rem)", "min(48%, 5.5rem)", "min(72%, 8.5rem)", "min(78%, 9.5rem)"],
  ["min(62%, 7rem)", "min(74%, 8.5rem)", "min(58%, 6.5rem)", "min(46%, 5rem)", "min(60%, 7rem)", "min(66%, 7.5rem)", "min(58%, 6.5rem)"],
  ["min(56%, 6.5rem)", "min(70%, 8rem)"],
] as const;

function WorkspaceRailItemsSkeleton() {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const compactRail = isCollapsed && renderMode !== "drawer" && renderMode !== "drawer-content";
  return (
    <VStack
      gap={compactRail ? 2 : 3}
      hAlign={compactRail ? "center" : undefined}
      className="workspace-rail-skeleton"
      aria-hidden="true"
    >
      {RAIL_SKELETON_GROUPS.map((group, groupIndex) => (
        <VStack key={groupIndex} gap={1} hAlign={compactRail ? "center" : undefined}>
          {!compactRail && groupIndex > 0 && (
            <Skeleton width="var(--spacing-12)" height="var(--spacing-3)" radius={1} />
          )}
          {group.map((width, itemIndex) => (
            <Skeleton
              key={itemIndex}
              width={compactRail ? "var(--size-element-sm)" : width}
              height="var(--size-element-sm)"
              radius={1}
            />
          ))}
        </VStack>
      ))}
    </VStack>
  );
}

function WorkspaceRailDockSkeleton() {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const compactRail = isCollapsed && renderMode !== "drawer" && renderMode !== "drawer-content";
  return (
    <VStack
      gap={1}
      hAlign={compactRail ? "center" : undefined}
      className="workspace-rail-dock-skeleton"
      aria-hidden="true"
    >
      <Divider />
      <Skeleton
        width={compactRail ? "var(--size-element-md)" : "100%"}
        height={compactRail ? "var(--size-element-md)" : "var(--spacing-10)"}
        radius={compactRail ? "rounded" : 1}
      />
    </VStack>
  );
}

function RailTopToggle({ onExpandActivate }: { onExpandActivate: () => void }) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  if (!isCollapsed || renderMode === "drawer" || renderMode === "drawer-content") return null;
  return (
    <HStack justify="center" className="rail-collapsed-expand">
      <Tooltip content="Expand sidebar" placement="end">
        <SideNavCollapseButton size="sm" className="rail-collapse-btn" onClick={onExpandActivate}>
          <SidebarToggleIcon isCollapsed />
        </SideNavCollapseButton>
      </Tooltip>
    </HStack>
  );
}

function WorkspaceRailHeader({
  isCompact,
  headingHref,
  expandFocusPendingRef,
}: {
  isCompact: boolean;
  headingHref: string;
  expandFocusPendingRef: RefObject<boolean>;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const collapseButtonRef = useRef<HTMLButtonElement>(null);
  const railMode = !isCompact && renderMode !== "drawer" && renderMode !== "drawer-content";
  const showInlineCollapse = railMode && !isCollapsed;

  useEffect(() => {
    if (!showInlineCollapse || !expandFocusPendingRef.current) return;
    expandFocusPendingRef.current = false;
    window.requestAnimationFrame(() => collapseButtonRef.current?.focus());
  }, [showInlineCollapse, expandFocusPendingRef]);

  return (
    <SideNavHeading
      icon={<WorkspaceBrandMark />}
      heading="Open Compliance"
      headingHref={headingHref}
      headerEndContent={
        showInlineCollapse ? (
          <Tooltip content="Collapse sidebar" placement="below">
            <SideNavCollapseButton ref={collapseButtonRef} size="sm" className="rail-collapse-btn">
              <SidebarToggleIcon isCollapsed={false} />
            </SideNavCollapseButton>
          </Tooltip>
        ) : undefined
      }
      className="workspace-rail-heading"
    />
  );
}

export function SignedRailDockSlot({
  renderAccountMenu,
}: {
  renderAccountMenu: (options: { compactRail: boolean; isInDrawer: boolean }) => ReactNode;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const isInDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const compactRail = isCollapsed && !isInDrawer;
  const accountMenu = renderAccountMenu({ compactRail, isInDrawer });
  return (
    <VStack
      gap={1}
      className={compactRail ? "workspace-rail-dock workspace-rail-dock-collapsed" : "workspace-rail-dock"}
      data-in-drawer={isInDrawer ? "true" : undefined}
    >
      <Divider />
      {compactRail ? <HStack justify="center">{accountMenu}</HStack> : accountMenu}
    </VStack>
  );
}

export function PublicRailDockSlot({
  renderAppearance,
  onOpenAbout,
}: {
  renderAppearance: (options: { compactRail: boolean }) => ReactNode;
  onOpenAbout: () => void;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const isInDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  if (isCollapsed && !isInDrawer) {
    return (
      <VStack gap={1} className="workspace-rail-dock workspace-rail-dock-collapsed">
        <Divider />
        <VStack gap={1.5} hAlign="center">
          {renderAppearance({ compactRail: true })}
          <Button
            label="About"
            variant="ghost"
            size="sm"
            isIconOnly
            icon={<Icon icon="info" size="sm" />}
            tooltip="About"
            onClick={onOpenAbout}
          />
        </VStack>
      </VStack>
    );
  }
  return (
    <VStack gap={1} className="workspace-rail-dock" data-in-drawer={isInDrawer ? "true" : undefined}>
      <Divider />
      <VStack gap={0.5} className="workspace-public-dock">
        {renderAppearance({ compactRail: false })}
        <Button
          label="About"
          variant="ghost"
          size="sm"
          width="100%"
          icon={<Icon icon="info" size="sm" />}
          className="workspace-public-dock-action"
          onClick={onOpenAbout}
        />
      </VStack>
    </VStack>
  );
}

function findRailScroller(container: HTMLElement, items: HTMLElement | null): HTMLElement | null {
  if (!items || !container.contains(items)) return null;
  for (
    let node: HTMLElement | null = items;
    node;
    node = node === container ? null : node.parentElement
  ) {
    const overflowY = window.getComputedStyle(node).overflowY;
    if (overflowY === "auto" || overflowY === "scroll") {
      return node;
    }
  }
  return null;
}

function readPseudoBlockSize(element: Element | null, pseudo: "::before" | "::after"): number {
  if (!element) return 0;
  const value = Number.parseFloat(window.getComputedStyle(element, pseudo).height);
  return Number.isFinite(value) && value > 0 ? value : 0;
}

function isRailLinkHiddenBelow(rect: DOMRect, scrollerBottom: number): boolean {
  return rect.height > 0 && rect.top + rect.height / 2 >= scrollerBottom;
}

function isFocusInRail(container: HTMLElement | null, cue: HTMLElement | null): boolean {
  const active = document.activeElement;
  if (!(active instanceof HTMLElement)) return false;
  if (cue && active === cue) return true;
  return Boolean(container && container.contains(active));
}

function isNodeInRail(container: HTMLElement | null, cue: HTMLElement | null, target: EventTarget | null): boolean {
  if (!(target instanceof Node)) return false;
  if (cue && (target === cue || cue.contains(target))) return true;
  return Boolean(container && container.contains(target));
}

function updateRailOverflowEdges(container: HTMLElement, scroller: HTMLElement): number {
  const hasTop = scroller.scrollTop > 1;
  const hasBottom = scroller.scrollTop + scroller.clientHeight < scroller.scrollHeight - 1;
  if (hasTop) {
    container.setAttribute("data-oc-rail-overflow-top", "true");
  } else {
    container.removeAttribute("data-oc-rail-overflow-top");
  }
  if (hasBottom) {
    container.setAttribute("data-oc-rail-overflow-bottom", "true");
  } else {
    container.removeAttribute("data-oc-rail-overflow-bottom");
  }
  if (!hasBottom) return 0;
  const scrollerRect = scroller.getBoundingClientRect();
  let hiddenBelow = 0;
  for (const link of scroller.querySelectorAll<HTMLElement>("a.workspace-sidebar-link")) {
    if (isRailLinkHiddenBelow(link.getBoundingClientRect(), scrollerRect.bottom)) {
      hiddenBelow += 1;
    }
  }
  return hiddenBelow;
}

function RailSelectedItemAligner({
  selectedKey,
  navSignature,
  isCompact,
  mobileNavOpen,
  sideNavRef,
  railItemsRef,
  railFooterRef,
}: {
  selectedKey: string | undefined;
  navSignature: string;
  isCompact: boolean;
  mobileNavOpen: boolean;
  sideNavRef: RefObject<HTMLElement | null>;
  railItemsRef: RefObject<HTMLDivElement | null>;
  railFooterRef: RefObject<HTMLDivElement | null>;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const compactRail = isCollapsed && renderMode !== "drawer" && renderMode !== "drawer-content";
  const [hiddenBelowCount, setHiddenBelowCount] = useState(0);
  const scrollerRef = useRef<HTMLElement | null>(null);
  const containerRef = useRef<HTMLElement | null>(null);
  const cueRef = useRef<HTMLButtonElement | null>(null);
  const pendingFocusTargetRef = useRef<HTMLElement | null>(null);

  useEffect(() => () => {
    pendingFocusTargetRef.current = null;
    const container = containerRef.current;
    if (container) {
      container.removeAttribute("data-oc-rail-overflow-top");
      container.removeAttribute("data-oc-rail-overflow-bottom");
      containerRef.current = null;
    }
  }, []);

  const handleScrollMore = useCallback((event: MouseEvent<HTMLButtonElement>) => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const maxScroll = Math.max(0, scroller.scrollHeight - scroller.clientHeight);
    if (maxScroll <= scroller.scrollTop) return;
    const activatedCue = event.currentTarget;
    const scrollerRect = scroller.getBoundingClientRect();
    const firstHiddenLink = [...scroller.querySelectorAll<HTMLElement>("a.workspace-sidebar-link")].find(
      (link) => isRailLinkHiddenBelow(link.getBoundingClientRect(), scrollerRect.bottom),
    );
    const fallbackLink = railFooterRef.current?.querySelector<HTMLElement>("a.workspace-sidebar-link") ?? null;
    pendingFocusTargetRef.current = isFocusInRail(containerRef.current, activatedCue)
      ? (firstHiddenLink ?? fallbackLink)
      : null;
    const remaining = maxScroll - scroller.scrollTop;
    const target = remaining <= scroller.clientHeight
      ? maxScroll
      : Math.min(maxScroll, scroller.scrollTop + Math.floor(scroller.clientHeight * 0.75));
    const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    scroller.scrollTo({ top: target, behavior: reducedMotion ? "auto" : "smooth" });
    if (reducedMotion && containerRef.current) {
      const hiddenBelow = updateRailOverflowEdges(containerRef.current, scroller);
      const focusTarget = pendingFocusTargetRef.current;
      pendingFocusTargetRef.current = null;
      if (focusTarget?.isConnected && isFocusInRail(containerRef.current, activatedCue)) {
        focusTarget.focus({ preventScroll: true });
      }
      setHiddenBelowCount((prev) => (prev === hiddenBelow ? prev : hiddenBelow));
    }
  }, [railFooterRef]);

  // Keep the selected outer rail item scrolled inside the visible middle region above Settings
  // and the account dock, and keep scroll-edge cues in step with viewport, dock, and nav changes.
  useEffect(() => {
    if (isCompact && !mobileNavOpen) {
      if (containerRef.current) {
        containerRef.current.removeAttribute("data-oc-rail-overflow-top");
        containerRef.current.removeAttribute("data-oc-rail-overflow-bottom");
        containerRef.current = null;
      }
      scrollerRef.current = null;
      pendingFocusTargetRef.current = null;
      setHiddenBelowCount(0);
      return;
    }

    let cancelled = false;
    let retryFrameId: number | null = null;
    let attachedScroller: HTMLElement | null = null;
    let attachedContainer: HTMLElement | null = null;
    let resizeObserver: ResizeObserver | null = null;

    const syncEdges = (container: HTMLElement, scroller: HTMLElement) => {
      const hiddenBelow = updateRailOverflowEdges(container, scroller);
      const pendingTarget = pendingFocusTargetRef.current;
      if (pendingTarget) {
        if (!pendingTarget.isConnected || !isFocusInRail(container, cueRef.current)) {
          pendingFocusTargetRef.current = null;
        } else {
          const scrollerRect = scroller.getBoundingClientRect();
          const revealed = hiddenBelow === 0
            || !isRailLinkHiddenBelow(pendingTarget.getBoundingClientRect(), scrollerRect.bottom);
          if (revealed) {
            pendingFocusTargetRef.current = null;
            pendingTarget.focus({ preventScroll: true });
          }
        }
      }
      setHiddenBelowCount((prev) => (prev === hiddenBelow ? prev : hiddenBelow));
    };

    const alignSelectedRailItem = (container: HTMLElement, scroller: HTMLElement) => {
      const initialHidden = updateRailOverflowEdges(container, scroller);
      if (selectedKey) {
        const selected = scroller.querySelector<HTMLElement>('[aria-current="page"]');
        if (selected) {
          const scrollerRect = scroller.getBoundingClientRect();
          const itemRect = selected.getBoundingClientRect();
          if (scrollerRect.height > 0 && itemRect.height > 0) {
            const scrollerStyle = window.getComputedStyle(scroller);
            const padTop = Number.parseFloat(scrollerStyle.paddingBlockStart) || 0;
            const padBottom = Number.parseFloat(scrollerStyle.paddingBlockEnd) || 0;
            const dock = container.querySelector<HTMLElement>(".workspace-rail-dock");
            const dockRect = dock?.getBoundingClientRect();
            const visibleBottom =
              dockRect && dockRect.top > scrollerRect.top
                ? Math.min(scrollerRect.bottom, dockRect.top)
                : scrollerRect.bottom;
            const topFade = isCompact
              ? readPseudoBlockSize(scroller.closest("nav"), "::before")
              : readPseudoBlockSize(container.firstElementChild, "::after");
            const bottomFade = readPseudoBlockSize(railFooterRef.current?.parentElement ?? null, "::before");
            const cueEl = !compactRail
              ? railFooterRef.current?.querySelector<HTMLElement>(".workspace-rail-scroll-cue") ?? null
              : null;
            const cueReach = cueEl
              ? Math.max(0, scrollerRect.bottom - cueEl.getBoundingClientRect().top)
              : 0;
            const scrollPadEnd = !compactRail && initialHidden > 0
              ? Number.parseFloat(scrollerStyle.scrollPaddingBlockEnd) || 0
              : 0;
            const bottomOverlay = Math.max(bottomFade, cueReach, scrollPadEnd);
            const availableHeight = Math.max(0, visibleBottom - scrollerRect.top);
            const fitsWithFades = itemRect.height + topFade + bottomOverlay + padTop + padBottom <= availableHeight;
            const topClearance = fitsWithFades ? topFade + padTop : padTop;
            const bottomClearance = fitsWithFades ? bottomOverlay + padBottom : padBottom;
            const maxScroll = Math.max(0, scroller.scrollHeight - scroller.clientHeight);
            const edgeSnapThreshold = itemRect.height / 2;
            let nextScrollTop = scroller.scrollTop;

            if (itemRect.top < scrollerRect.top + topClearance) {
              nextScrollTop = Math.max(
                0,
                scroller.scrollTop - Math.ceil(scrollerRect.top + topClearance - itemRect.top),
              );
              if (
                nextScrollTop <= edgeSnapThreshold
                && itemRect.bottom + scroller.scrollTop <= visibleBottom - bottomClearance
              ) {
                nextScrollTop = 0;
              }
            } else if (itemRect.bottom > visibleBottom - bottomClearance) {
              nextScrollTop = Math.min(
                maxScroll,
                scroller.scrollTop + Math.ceil(itemRect.bottom - (visibleBottom - bottomClearance)),
              );
              if (
                maxScroll - nextScrollTop <= edgeSnapThreshold
                && itemRect.top - (maxScroll - scroller.scrollTop) >= scrollerRect.top + topClearance
              ) {
                nextScrollTop = maxScroll;
              }
            }

            if (nextScrollTop !== scroller.scrollTop) {
              scroller.scrollTop = Math.min(maxScroll, Math.max(0, nextScrollTop));
            }
          }
        }
      }
      syncEdges(container, scroller);
    };

    const onScroll = () => {
      if (attachedContainer && attachedScroller) {
        syncEdges(attachedContainer, attachedScroller);
      }
    };

    const onScrollEnd = () => {
      if (attachedContainer && attachedScroller) {
        syncEdges(attachedContainer, attachedScroller);
      }
      pendingFocusTargetRef.current = null;
    };

    const clearPendingFocus = () => {
      pendingFocusTargetRef.current = null;
    };

    const onDocumentFocusIn = (event: FocusEvent) => {
      if (pendingFocusTargetRef.current && !isNodeInRail(attachedContainer, cueRef.current, event.target)) {
        pendingFocusTargetRef.current = null;
      }
    };

    const onContainerFocusOut = (event: FocusEvent) => {
      if (pendingFocusTargetRef.current && !isNodeInRail(attachedContainer, cueRef.current, event.relatedTarget)) {
        pendingFocusTargetRef.current = null;
      }
    };

    const onDocumentPointerDown = (event: PointerEvent) => {
      if (pendingFocusTargetRef.current && !isNodeInRail(attachedContainer, cueRef.current, event.target)) {
        pendingFocusTargetRef.current = null;
      }
    };

    const scheduleRetry = (allowRetry: boolean) => {
      if (allowRetry) {
        retryFrameId = window.requestAnimationFrame(() => attachAndAlign(false));
      }
    };

    const attachAndAlign = (allowRetry: boolean) => {
      if (cancelled) return;
      const items = railItemsRef.current;
      const container = isCompact
        ? items?.closest<HTMLElement>(".astryx-mobile-nav-drawer") ?? null
        : sideNavRef.current ?? items?.closest<HTMLElement>("nav.workspace-sidebar") ?? null;
      if (!container || !container.isConnected) {
        scheduleRetry(allowRetry);
        return;
      }

      const scroller = findRailScroller(container, items);
      if (!scroller) {
        scheduleRetry(allowRetry);
        return;
      }

      const scrollerRect = scroller.getBoundingClientRect();
      if (scrollerRect.height <= 0) {
        scheduleRetry(allowRetry);
        return;
      }

      attachedContainer = container;
      attachedScroller = scroller;
      containerRef.current = container;
      scrollerRef.current = scroller;
      const readOuterHeights = () => ({
        containerHeight: Math.round(container.getBoundingClientRect().height),
        dockHeight: Math.round(container.querySelector<HTMLElement>(".workspace-rail-dock")?.getBoundingClientRect().height ?? 0),
      });
      let outerHeights = readOuterHeights();

      scroller.addEventListener("scroll", onScroll, { passive: true });
      scroller.addEventListener("scrollend", onScrollEnd, { passive: true });
      scroller.addEventListener("wheel", clearPendingFocus, { passive: true });
      scroller.addEventListener("touchstart", clearPendingFocus, { passive: true });
      container.addEventListener("focusout", onContainerFocusOut);
      document.addEventListener("focusin", onDocumentFocusIn, true);
      document.addEventListener("pointerdown", onDocumentPointerDown, true);
      if (typeof ResizeObserver !== "undefined") {
        resizeObserver = new ResizeObserver(() => {
          if (cancelled) return;
          const nextHeights = readOuterHeights();
          if (
            nextHeights.containerHeight !== outerHeights.containerHeight
            || nextHeights.dockHeight !== outerHeights.dockHeight
          ) {
            outerHeights = nextHeights;
            alignSelectedRailItem(container, scroller);
          } else {
            syncEdges(container, scroller);
          }
        });
        resizeObserver.observe(scroller);
      }

      alignSelectedRailItem(container, scroller);
    };

    const frameId = window.requestAnimationFrame(() => attachAndAlign(true));
    return () => {
      cancelled = true;
      pendingFocusTargetRef.current = null;
      window.cancelAnimationFrame(frameId);
      if (retryFrameId !== null) window.cancelAnimationFrame(retryFrameId);
      if (attachedScroller) {
        attachedScroller.removeEventListener("scroll", onScroll);
        attachedScroller.removeEventListener("scrollend", onScrollEnd);
        attachedScroller.removeEventListener("wheel", clearPendingFocus);
        attachedScroller.removeEventListener("touchstart", clearPendingFocus);
      }
      if (attachedContainer) {
        attachedContainer.removeEventListener("focusout", onContainerFocusOut);
      }
      document.removeEventListener("focusin", onDocumentFocusIn, true);
      document.removeEventListener("pointerdown", onDocumentPointerDown, true);
      resizeObserver?.disconnect();
    };
  }, [selectedKey, navSignature, isCompact, mobileNavOpen, isCollapsed, compactRail, sideNavRef, railItemsRef, railFooterRef]);

  if (hiddenBelowCount <= 0) return null;

  const cueLabel = `Scroll down to ${hiddenBelowCount} more navigation ${hiddenBelowCount === 1 ? "item" : "items"}`;
  if (compactRail) {
    return (
      <HStack justify="center" className="workspace-rail-scroll-cue-collapsed-row">
        <Tooltip content={`${hiddenBelowCount} more`} placement="end">
          <button
            ref={cueRef}
            type="button"
            className="workspace-rail-scroll-cue workspace-rail-scroll-cue-collapsed"
            aria-label={cueLabel}
            onClick={handleScrollMore}
          >
            <Icon icon="chevronDown" size="xsm" />
          </button>
        </Tooltip>
      </HStack>
    );
  }

  return (
    <button
      ref={cueRef}
      type="button"
      className="workspace-rail-scroll-cue"
      aria-label={cueLabel}
      onClick={handleScrollMore}
    >
      <Icon icon="chevronDown" size="xsm" />
      <span>{hiddenBelowCount} more</span>
    </button>
  );
}

/**
 * Shared workspace shell frame (LAYOUT-SPEC §2 "The shell" and Q4):
 * `AppShell` keeps `contentPadding={0}` ([T:shell-side-nav:190]), collapses the SideNav rail
 * at `breakpoint: "lg"` (1024 px, Q4), and renders the active route's `Page` directly with no outer wrapper.
 */
export function WorkspaceShellFrame({
  headingHref,
  publicLinks,
  navGroups,
  pinnedFooterNav,
  footer,
  railPending = false,
  expectInnerSidebar = false,
  onNavigate,
  overlays,
  children,
}: {
  headingHref: string;
  publicLinks?: readonly ShellNavItem[];
  navGroups: readonly ShellNavGroup[];
  pinnedFooterNav?: ShellNavItem;
  footer: ReactNode;
  /** True on a fresh device while the rail's privacy and account gates resolve for the first time. */
  railPending?: boolean;
  /** True when the active desktop route hosts an inner sidebar, so SideNav mounts collapsed on render 1. */
  expectInnerSidebar?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  overlays?: ReactNode;
  children: ReactNode;
}) {
  const isCompact = useIsCompact();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const { reportedShown, reportedHidden, controller: innerSidebarController } = useRailInnerSidebarState();
  const hasInnerSidebar = reportedShown || (!reportedHidden && !isCompact && expectInnerSidebar);
  const [userCollapsed, setUserCollapsed] = useState<boolean>(() => readRailCollapsed());
  const [innerSidebarExpanded, setInnerSidebarExpanded] = useState(false);
  const expandFocusPendingRef = useRef(false);
  const mobileToggleRef = useRef<HTMLButtonElement>(null);
  const sideNavRef = useRef<HTMLElement>(null);
  const railItemsRef = useRef<HTMLDivElement>(null);
  const railFooterRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (!hasInnerSidebar) {
      setInnerSidebarExpanded(false);
    }
  }, [hasInnerSidebar]);

  const isRailCollapsed = hasInnerSidebar ? !innerSidebarExpanded : userCollapsed;

  const handleRailCollapsedChange = useCallback((nextCollapsed: boolean) => {
    if (hasInnerSidebar) {
      setInnerSidebarExpanded(!nextCollapsed);
      return;
    }
    setUserCollapsed(nextCollapsed);
    try {
      window.localStorage.setItem(railCollapsedKey, String(nextCollapsed));
    } catch {
      // Without storage the rail simply opens expanded on the next visit.
    }
  }, [hasInnerSidebar]);

  const navItemSize = isCompact ? "md" : "sm";

  const selectedKey =
    pinnedFooterNav?.isSelected
      ? pinnedFooterNav.key
      : publicLinks?.find((item) => item.isSelected)?.key
        ?? navGroups.flatMap((group) => group.items).find((item) => item.isSelected)?.key;

  const navSignature = [
    ...(publicLinks?.map((item) => item.key) ?? []),
    ...navGroups.flatMap((group) => group.items.map((item) => item.key)),
    pinnedFooterNav?.key ?? "",
  ].join(",");

  const handleMobileNavOpenChange = useCallback((open: boolean) => {
    setMobileNavOpen(open);
    if (open) return;
    window.setTimeout(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        mobileToggleRef.current?.focus();
      }
    }, 280);
  }, []);

  const sideNav = (
    <SideNav
      ref={sideNavRef}
      aria-label="Workspace navigation"
      className="workspace-sidebar"
      // Controlled collapse combines the member's remembered preference with inner-sidebar auto-collapse:
      // whenever a desktop inner sidebar shows, the rail collapses to icons while the toggle still expands it.
      collapsible={!isCompact ? { hasButton: false, isCollapsed: isRailCollapsed, onCollapsedChange: handleRailCollapsedChange } : false}
      header={(
        <RailNavScope>
          <WorkspaceRailHeader
            isCompact={isCompact}
            headingHref={headingHref}
            expandFocusPendingRef={expandFocusPendingRef}
          />
        </RailNavScope>
      )}
      topContent={!isCompact ? (
        <RailTopToggle
          onExpandActivate={() => {
            expandFocusPendingRef.current = true;
          }}
        />
      ) : undefined}
      footer={(
        <div
          ref={railFooterRef}
          className="workspace-rail-footer"
          data-has-pinned-nav={!railPending && pinnedFooterNav ? "true" : undefined}
        >
          {!railPending && (
            <RailSelectedItemAligner
              selectedKey={selectedKey}
              navSignature={navSignature}
              isCompact={isCompact}
              mobileNavOpen={mobileNavOpen}
              sideNavRef={sideNavRef}
              railItemsRef={railItemsRef}
              railFooterRef={railFooterRef}
            />
          )}
          {railPending ? (
            <WorkspaceRailDockSkeleton />
          ) : (
            <>
              {pinnedFooterNav && (
                <RailNavScope>
                  <SideNavSection title="Workspace settings" isHeaderHidden className="workspace-sidebar-pinned-section">
                    <SideNavItem
                      key={pinnedFooterNav.key}
                      size={navItemSize}
                      label={pinnedFooterNav.label}
                      href={pinnedFooterNav.href}
                      icon={pinnedFooterNav.icon}
                      isSelected={pinnedFooterNav.isSelected}
                      className="workspace-sidebar-link"
                      onClick={onNavigate}
                    />
                  </SideNavSection>
                </RailNavScope>
              )}
              {footer}
            </>
          )}
        </div>
      )}
    >
      <div ref={railItemsRef} className="workspace-rail-items">
        {railPending ? (
          <WorkspaceRailItemsSkeleton />
        ) : (
          <RailNavScope>
            {publicLinks?.map((link) => (
              <SideNavItem
                key={link.href}
                size={navItemSize}
                label={link.label}
                href={link.href}
                icon={link.icon}
                isSelected={link.isSelected}
                className="workspace-sidebar-link"
                onClick={onNavigate}
              />
            ))}
            {navGroups.map((group, index) => (
              <SideNavSection
                key={group.id}
                title={group.title}
                isHeaderHidden={group.isHeaderHidden}
                className={
                  group.isHeaderHidden
                    ? "workspace-sidebar-section"
                    : index === 0
                      ? "workspace-sidebar-section"
                      : "workspace-sidebar-section workspace-sidebar-section-grouped"
                }
              >
                {group.items.map((item) => (
                  <SideNavItem
                    key={item.key}
                    size={navItemSize}
                    label={item.label}
                    href={item.href}
                    icon={item.icon}
                    isSelected={item.isSelected}
                    className="workspace-sidebar-link"
                    onClick={onNavigate}
                  />
                ))}
              </SideNavSection>
            ))}
          </RailNavScope>
        )}
      </div>
    </SideNav>
  );

  const compactTopNav = isCompact ? (
    <TopNav
      className="workspace-compact-topbar"
      heading={(
        <HStack gap={2} vAlign="center" className="workspace-compact-heading">
          <WorkspaceBrandMark />
          <Text as="span" type="label" weight="semibold" className="workspace-compact-app">
            Open Compliance
          </Text>
        </HStack>
      )}
      endContent={(
        <HStack gap={1} wrap="wrap" justify="end" vAlign="center" className="workspace-top-actions">
          <Tooltip content="Open navigation" placement="below">
            <MobileNavToggle
              ref={mobileToggleRef}
              onClick={(event) => {
                event.currentTarget.focus();
              }}
            />
          </Tooltip>
        </HStack>
      )}
    />
  ) : undefined;

  return (
    <AppShell
      className="signed-workspace"
      height="fill"
      variant="elevated"
      contentPadding={0}
      mobileNav={{ breakpoint: "lg", hasToggle: false, onOpenChange: handleMobileNavOpenChange }}
      sideNav={sideNav}
      topNav={compactTopNav}
    >
      <RailInnerSidebarProvider controller={innerSidebarController}>
        {children}
      </RailInnerSidebarProvider>
      {overlays}
    </AppShell>
  );
}
