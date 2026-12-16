import { AppShell, useAppShellMobile } from "@astryxdesign/core/AppShell";
import { BottomSheet } from "@astryxdesign/core/BottomSheet";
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
  SideNavRenderContext,
  SideNavSection,
  useSideNavCollapse,
  useSideNavRenderMode,
} from "@astryxdesign/core/SideNav";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { TopNav } from "@astryxdesign/core/TopNav";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import {
  CommandMenu,
  CommandMenuTrigger,
  followRailHref,
  useCommandMenuShortcut,
  type RecordCommand,
  type ShellCommand,
} from "../CommandMenu";
import type { NavIcon } from "../../workspace-nav";
import { RailItemIcon } from "../nav-icons";
import "../shell.css";
import { WorkspaceBrandMark } from "./BrandMark";

export type ShellNavItem = {
  key: string;
  label: string;
  href: string;
  icon: NavIcon;
  isSelected: boolean;
  /** Unread items behind this place (the inbox), shown as a small count on its icon while above zero. */
  count?: number;
};

/** The inbox's name with its unread count, as a screen reader hears the trigger. */
function inboxLabel(count: number | undefined): string {
  return count !== undefined && count > 0 ? `Inbox, ${count} unread` : "Inbox";
}

/**
 * The inbox beside Search in the rail's heading row (and in the compact top bar), so the rail keeps its height. A
 * small count sits on the icon while anything is unread.
 */
function InboxTrigger({ item, onNavigate }: { item: ShellNavItem; onNavigate?: (event: MouseEvent) => void }) {
  const count = item.count ?? 0;
  return (
    <span className="oc-inbox-trigger" data-selected={item.isSelected ? "true" : undefined}>
      <Button
        label={inboxLabel(item.count)}
        variant="ghost"
        size="sm"
        isIconOnly
        icon={<RailItemIcon icon={item.icon} isSelected={item.isSelected} />}
        tooltip="Inbox"
        href={item.href}
        className="oc-command-trigger-icon"
        onClick={onNavigate}
      />
      {count > 0 && (
        <span className="oc-inbox-count" aria-hidden="true">{count > 99 ? "99+" : count}</span>
      )}
    </span>
  );
}

export type ShellNavGroup = {
  id: string;
  title: string;
  isHeaderHidden?: boolean;
  items: readonly ShellNavItem[];
};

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
      className="workspace-rail-skeleton oc-skeleton-pulse"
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
              width={compactRail ? "var(--size-element-md)" : width}
              height="var(--size-element-md)"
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
      className="workspace-rail-dock-skeleton oc-skeleton-pulse"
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

function RailTopContent({
  isCompact,
  onExpandActivate,
  onOpenCommandMenu,
  inbox,
  onNavigate,
}: {
  isCompact: boolean;
  onExpandActivate: () => void;
  onOpenCommandMenu?: () => void;
  inbox?: ShellNavItem;
  onNavigate?: (event: MouseEvent) => void;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const { closeMobileNav } = useAppShellMobile();
  const compactRail = !isCompact && isCollapsed && renderMode !== "drawer" && renderMode !== "drawer-content";
  if (compactRail) {
    return (
      <VStack gap={1} hAlign="center" className="rail-collapsed-expand">
        <Tooltip content="Expand sidebar" placement="end">
          <SideNavCollapseButton size="sm" className="rail-collapse-btn" onClick={onExpandActivate}>
            <SidebarToggleIcon isCollapsed />
          </SideNavCollapseButton>
        </Tooltip>
        {onOpenCommandMenu && <CommandMenuTrigger compact onOpen={onOpenCommandMenu} />}
        {inbox && <InboxTrigger item={inbox} onNavigate={onNavigate} />}
      </VStack>
    );
  }
  // The open desktop rail carries the trigger in its heading row (beside Collapse), so the rail keeps its height and
  // its 17 items still fit at 1440 × 900. The navigation drawer and sheet scroll, so they show the full search row.
  if (!onOpenCommandMenu || (!isCompact && renderMode !== "drawer" && renderMode !== "drawer-content")) return null;
  return (
    <div className="oc-rail-search">
      <CommandMenuTrigger
        compact={false}
        onOpen={() => {
          // The palette replaces the navigation drawer, so a chosen page is not left under it.
          closeMobileNav();
          onOpenCommandMenu();
        }}
      />
    </div>
  );
}

function WorkspaceRailHeader({
  isCompact,
  headingHref,
  expandFocusPendingRef,
  onOpenCommandMenu,
  inbox,
  onNavigate,
}: {
  isCompact: boolean;
  headingHref: string;
  expandFocusPendingRef: RefObject<boolean>;
  onOpenCommandMenu?: () => void;
  inbox?: ShellNavItem;
  onNavigate?: (event: MouseEvent) => void;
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
          <HStack gap={0} vAlign="center" className="oc-rail-heading-actions">
            {inbox ? (
              // With the inbox in the row there is no room for a third button beside the product name, so Collapse
              // sits over the brand mark and shows when the heading row is hovered or the button has focus.
              <span className="oc-rail-collapse-over-mark">
                <Tooltip content="Collapse sidebar" placement="below">
                  <SideNavCollapseButton ref={collapseButtonRef} size="sm" className="rail-collapse-btn">
                    <SidebarToggleIcon isCollapsed={false} />
                  </SideNavCollapseButton>
                </Tooltip>
              </span>
            ) : null}
            {inbox && <InboxTrigger item={inbox} onNavigate={onNavigate} />}
            {onOpenCommandMenu && <CommandMenuTrigger compact onOpen={onOpenCommandMenu} />}
            {inbox ? null : (
              <Tooltip content="Collapse sidebar" placement="below">
                <SideNavCollapseButton ref={collapseButtonRef} size="sm" className="rail-collapse-btn">
                  <SidebarToggleIcon isCollapsed={false} />
                </SideNavCollapseButton>
              </Tooltip>
            )}
          </HStack>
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

function updateRailOverflowEdges(container: HTMLElement, scroller: HTMLElement): void {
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
  const containerRef = useRef<HTMLElement | null>(null);

  useEffect(() => () => {
    const container = containerRef.current;
    if (container) {
      container.removeAttribute("data-oc-rail-overflow-top");
      container.removeAttribute("data-oc-rail-overflow-bottom");
      containerRef.current = null;
    }
  }, []);

  // Keep the selected outer rail item scrolled inside the visible middle region above Settings
  // and the account dock, and keep scroll-edge attributes in step with viewport, dock, and nav changes.
  // R8: the rail scrolls cleanly with no floating overflow chip over sidebar items at any height.
  useEffect(() => {
    if (isCompact && !mobileNavOpen) {
      if (containerRef.current) {
        containerRef.current.removeAttribute("data-oc-rail-overflow-top");
        containerRef.current.removeAttribute("data-oc-rail-overflow-bottom");
        containerRef.current = null;
      }
      return;
    }

    let cancelled = false;
    let retryFrameId: number | null = null;
    let attachedScroller: HTMLElement | null = null;
    let attachedContainer: HTMLElement | null = null;
    let resizeObserver: ResizeObserver | null = null;

    const syncEdges = (container: HTMLElement, scroller: HTMLElement) => {
      updateRailOverflowEdges(container, scroller);
    };

    const alignSelectedRailItem = (container: HTMLElement, scroller: HTMLElement) => {
      updateRailOverflowEdges(container, scroller);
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
            const availableHeight = Math.max(0, visibleBottom - scrollerRect.top);
            const fitsWithFades = itemRect.height + topFade + bottomFade + padTop + padBottom <= availableHeight;
            const topClearance = fitsWithFades ? topFade + padTop : padTop;
            const bottomClearance = fitsWithFades ? bottomFade + padBottom : padBottom;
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

    const scheduleRetry = (allowRetry: boolean) => {
      if (allowRetry) {
        retryFrameId = window.requestAnimationFrame(() => attachAndAlign(false));
      }
    };

    const attachAndAlign = (allowRetry: boolean) => {
      if (cancelled) return;
      const items = railItemsRef.current;
      const container = isCompact
        ? items?.closest<HTMLElement>(".astryx-mobile-nav-drawer, .workspace-more-sheet") ?? null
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
      const readOuterHeights = () => ({
        containerHeight: Math.round(container.getBoundingClientRect().height),
        dockHeight: Math.round(container.querySelector<HTMLElement>(".workspace-rail-dock")?.getBoundingClientRect().height ?? 0),
      });
      let outerHeights = readOuterHeights();

      scroller.addEventListener("scroll", onScroll, { passive: true });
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
      window.cancelAnimationFrame(frameId);
      if (retryFrameId !== null) window.cancelAnimationFrame(retryFrameId);
      if (attachedScroller) {
        attachedScroller.removeEventListener("scroll", onScroll);
      }
      resizeObserver?.disconnect();
    };
  }, [selectedKey, navSignature, isCompact, mobileNavOpen, isCollapsed, compactRail, sideNavRef, railItemsRef, railFooterRef]);

  return null;
}

/** The rail items that stay one tap away in the bottom bar below 640 px, in bar order. */
const TAB_BAR_KEYS: readonly string[] = ["inbox", "overview", "my-work"];

/**
 * Below 640 px the rail's everyday places sit in a bottom bar, and "More" opens the whole rail in a sheet.
 * An item is marked as current the way the rail marks it: the selected fill alone. "More" carries that fill
 * while the current page is one the sheet holds.
 */
function WorkspaceTabBar({
  items,
  isMoreSelected,
  isMoreOpen,
  moreButtonRef,
  onOpenMore,
  onNavigate,
}: {
  items: readonly ShellNavItem[];
  isMoreSelected: boolean;
  isMoreOpen: boolean;
  moreButtonRef: RefObject<HTMLButtonElement | null>;
  onOpenMore: () => void;
  onNavigate?: (event: MouseEvent) => void;
}) {
  return (
    <nav aria-label="Primary navigation" className="workspace-tab-bar" data-oc-nav="rail">
      {items.map((item) => (
        <a
          key={item.key}
          href={item.href}
          className="workspace-tab-bar-item"
          aria-current={item.isSelected ? "page" : undefined}
          onClick={onNavigate}
        >
          <span className="oc-inbox-trigger">
            <RailItemIcon icon={item.icon} isSelected={item.isSelected} />
            {item.count !== undefined && item.count > 0 && (
              <span className="oc-inbox-count" aria-hidden="true">{item.count > 99 ? "99+" : item.count}</span>
            )}
          </span>
          <Text as="span">{item.label}</Text>
          {item.count !== undefined && item.count > 0 && (
            <VisuallyHidden>{`, ${item.count} unread`}</VisuallyHidden>
          )}
        </a>
      ))}
      <button
        ref={moreButtonRef}
        type="button"
        className="workspace-tab-bar-item"
        aria-haspopup="dialog"
        aria-expanded={isMoreOpen}
        data-selected={isMoreSelected ? "true" : undefined}
        onClick={(event) => {
          event.currentTarget.focus();
          onOpenMore();
        }}
      >
        <span className="oc-inbox-trigger"><RailItemIcon icon="menu" isSelected={isMoreSelected} /></span>
        <Text as="span">More</Text>
      </button>
    </nav>
  );
}

/** The whole rail (every item, Settings and the account row) in a bottom sheet, as the drawer holds it from 640 px. */
function WorkspaceMoreSheet({
  isOpen,
  onOpenChange,
  finalFocusRef,
  children,
}: {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  finalFocusRef: RefObject<HTMLButtonElement | null>;
  children: ReactNode;
}) {
  return (
    <BottomSheet
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      finalFocusRef={finalFocusRef}
      label="Navigation"
      padding={0}
      height="tall"
    >
      <nav aria-label="Navigation" className="workspace-more-sheet">
        <SideNavRenderContext value="drawer-content">{children}</SideNavRenderContext>
      </nav>
    </BottomSheet>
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
  inbox,
  footer,
  railPending = false,
  onNavigate,
  overlays,
  commands,
  searchRecords,
  children,
}: {
  headingHref: string;
  publicLinks?: readonly ShellNavItem[];
  navGroups: readonly ShellNavGroup[];
  pinnedFooterNav?: ShellNavItem;
  /** The member's inbox, shown beside Search (and first in the narrow bottom bar) rather than as a rail item. */
  inbox?: ShellNavItem;
  footer: ReactNode;
  /** True on a fresh device while the rail's privacy and account gates resolve for the first time. */
  railPending?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  overlays?: ReactNode;
  /**
   * Shell commands the command menu lists after the pages (theme and the like). Given only in a shell that someone can
   * use; without it there is no command menu.
   */
  commands?: readonly ShellCommand[];
  /** Finds records for the command menu's typed words; without it the menu lists pages and commands only. */
  searchRecords?: (query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
  children: ReactNode;
}) {
  const isCompact = useIsCompact();
  const isNarrow = useIsNarrow();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [isRailCollapsed, setRailCollapsed] = useState<boolean>(() => readRailCollapsed());
  const expandFocusPendingRef = useRef(false);
  const mobileToggleRef = useRef<HTMLButtonElement>(null);
  const moreButtonRef = useRef<HTMLButtonElement>(null);
  const sideNavRef = useRef<HTMLElement>(null);
  const railItemsRef = useRef<HTMLDivElement>(null);
  const railFooterRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!isNarrow) setMoreOpen(false);
  }, [isNarrow]);

  // The member's own toggle is the only thing that collapses the rail: no page, area or record changes its shape.
  const handleRailCollapsedChange = useCallback((nextCollapsed: boolean) => {
    setRailCollapsed(nextCollapsed);
    try {
      window.localStorage.setItem(railCollapsedKey, String(nextCollapsed));
    } catch {
      // Without storage the rail simply opens expanded on the next visit.
    }
  }, []);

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

  const [commandMenuOpen, setCommandMenuOpen] = useState(false);
  const hasCommandMenu = commands !== undefined && !railPending;
  const openCommandMenu = useCallback(() => {
    setMoreOpen(false);
    setCommandMenuOpen(true);
  }, []);
  const handleCommandMenuOpenChange = useCallback((open: boolean) => {
    if (open) setMoreOpen(false);
    setCommandMenuOpen(open);
  }, []);
  useCommandMenuShortcut(hasCommandMenu && !commandMenuOpen, openCommandMenu);
  useEffect(() => {
    if (!hasCommandMenu) setCommandMenuOpen(false);
  }, [hasCommandMenu]);

  const allCommands = useMemo<readonly ShellCommand[]>(() => {
    if (!commands) return [];
    const pages: ShellCommand[] = [
      ...(publicLinks ?? []).map((item) => ({ item, area: "" })),
      ...(inbox ? [{ item: inbox, area: "" }] : []),
      ...navGroups.flatMap((group) => group.items.map((item) => ({ item, area: group.isHeaderHidden ? "" : group.title }))),
      ...(pinnedFooterNav ? [{ item: pinnedFooterNav, area: "" }] : []),
    ].map(({ item, area }) => ({
      id: `go:${item.key}`,
      label: item.label,
      group: "Go to",
      icon: item.icon,
      keywords: area ? [area] : [],
      hint: item.isSelected ? "Current page" : undefined,
      run: () => followRailHref(item.href),
    }));
    const layout: ShellCommand[] = isCompact ? [] : [{
      id: "shell:rail",
      label: isRailCollapsed ? "Expand sidebar" : "Collapse sidebar",
      group: "Layout",
      icon: "oc:sidebar",
      keywords: ["sidebar", "navigation", "rail"],
      run: () => {
        // The Search button the palette hands focus back to changes place with the rail, so focus follows the toggle.
        if (isRailCollapsed) {
          expandFocusPendingRef.current = true;
        } else {
          window.requestAnimationFrame(() => {
            sideNavRef.current?.querySelector<HTMLElement>(".rail-collapsed-expand .rail-collapse-btn")?.focus();
          });
        }
        handleRailCollapsedChange(!isRailCollapsed);
      },
    }];
    return [...pages, ...commands, ...layout];
  }, [commands, publicLinks, inbox, navGroups, pinnedFooterNav, isCompact, isRailCollapsed, handleRailCollapsedChange]);

  const allNavItems = [...(publicLinks ?? []), ...(inbox ? [inbox] : []), ...navGroups.flatMap((group) => group.items)];
  const tabBarItems = TAB_BAR_KEYS.flatMap((key) => allNavItems.filter((item) => item.key === key));
  const isMoreSelected = selectedKey !== undefined && !tabBarItems.some((item) => item.key === selectedKey);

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
      // Controlled collapse follows the member's remembered preference alone.
      collapsible={!isCompact ? { hasButton: false, isCollapsed: isRailCollapsed, onCollapsedChange: handleRailCollapsedChange } : false}
      header={(
        <RailNavScope>
          <WorkspaceRailHeader
            isCompact={isCompact}
            headingHref={headingHref}
            expandFocusPendingRef={expandFocusPendingRef}
            onOpenCommandMenu={hasCommandMenu ? openCommandMenu : undefined}
            inbox={inbox}
            onNavigate={onNavigate}
          />
        </RailNavScope>
      )}
      topContent={(
        <RailTopContent
          isCompact={isCompact}
          onExpandActivate={() => {
            expandFocusPendingRef.current = true;
          }}
          onOpenCommandMenu={hasCommandMenu ? openCommandMenu : undefined}
          inbox={inbox}
          onNavigate={onNavigate}
        />
      )}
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
              mobileNavOpen={isNarrow ? moreOpen : mobileNavOpen}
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
                      label={pinnedFooterNav.label}
                      href={pinnedFooterNav.href}
                      icon={<RailItemIcon icon={pinnedFooterNav.icon} isSelected={pinnedFooterNav.isSelected} />}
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
                label={link.label}
                href={link.href}
                icon={<RailItemIcon icon={link.icon} isSelected={link.isSelected} />}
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
                    label={item.label}
                    href={item.href}
                    icon={<RailItemIcon icon={item.icon} isSelected={item.isSelected} />}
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
      endContent={isNarrow ? undefined : (
        <HStack gap={1} wrap="wrap" justify="end" vAlign="center" className="workspace-top-actions">
          {inbox && <InboxTrigger item={inbox} onNavigate={onNavigate} />}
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
      data-oc-tab-bar={isNarrow ? "true" : undefined}
      mobileNav={isNarrow ? {
        breakpoint: "lg",
        hasToggle: false,
        isOpen: moreOpen,
        onOpenChange: setMoreOpen,
        content: (
          <>
            <WorkspaceTabBar
              items={tabBarItems}
              isMoreSelected={isMoreSelected}
              isMoreOpen={moreOpen}
              moreButtonRef={moreButtonRef}
              onOpenMore={() => setMoreOpen(true)}
              onNavigate={onNavigate}
            />
            <WorkspaceMoreSheet isOpen={moreOpen} onOpenChange={setMoreOpen} finalFocusRef={moreButtonRef}>
              {sideNav}
            </WorkspaceMoreSheet>
          </>
        ),
      } : { breakpoint: "lg", hasToggle: false, onOpenChange: handleMobileNavOpenChange }}
      sideNav={sideNav}
      topNav={compactTopNav}
    >
      {children}
      {overlays}
      {hasCommandMenu && (
        <CommandMenu
          commands={allCommands}
          isOpen={commandMenuOpen}
          onOpenChange={handleCommandMenuOpenChange}
          searchRecords={searchRecords}
        />
      )}
    </AppShell>
  );
}
