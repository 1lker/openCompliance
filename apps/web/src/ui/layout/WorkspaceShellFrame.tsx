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
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { TopNav } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import { useIsCompact } from "../breakpoints";
import type { NavIcon } from "../../workspace-nav";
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

function useRememberedRailCollapse(active: boolean) {
  const { isCollapsed, toggle } = useSideNavCollapse();
  const restored = useRef(false);
  const restoring = useRef(false);
  useLayoutEffect(() => {
    if (!active || restored.current) return;
    restored.current = true;
    if (readRailCollapsed() && !isCollapsed) {
      restoring.current = true;
      toggle();
    }
  }, [active, isCollapsed, toggle]);
  useEffect(() => {
    if (!active || !restored.current) return;
    if (restoring.current) {
      restoring.current = isCollapsed ? false : restoring.current;
      return;
    }
    try {
      window.localStorage.setItem(railCollapsedKey, String(isCollapsed));
    } catch {
      // Without storage the rail simply opens expanded on the next visit.
    }
  }, [active, isCollapsed]);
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
  useRememberedRailCollapse(railMode);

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
      gap={2}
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
      <VStack gap={2} className="workspace-rail-dock workspace-rail-dock-collapsed">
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
    <VStack gap={2} className="workspace-rail-dock" data-in-drawer={isInDrawer ? "true" : undefined}>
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

function updateRailOverflowEdges(container: HTMLElement, scroller: HTMLElement) {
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

  // Keep the selected outer rail item scrolled inside the visible middle region above Settings
  // and the account dock, and keep scroll-edge cues in step with viewport, dock, and nav changes.
  useEffect(() => {
    if (isCompact && !mobileNavOpen) return;

    let cancelled = false;
    let retryFrameId: number | null = null;
    let attachedScroller: HTMLElement | null = null;
    let attachedContainer: HTMLElement | null = null;
    let resizeObserver: ResizeObserver | null = null;

    const alignSelectedRailItem = (container: HTMLElement, scroller: HTMLElement) => {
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
      updateRailOverflowEdges(container, scroller);
    };

    const onScroll = () => {
      if (attachedContainer && attachedScroller) {
        updateRailOverflowEdges(attachedContainer, attachedScroller);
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
      scroller.addEventListener("scroll", onScroll, { passive: true });
      if (typeof ResizeObserver !== "undefined") {
        resizeObserver = new ResizeObserver(() => {
          if (!cancelled) alignSelectedRailItem(container, scroller);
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
      if (attachedScroller) attachedScroller.removeEventListener("scroll", onScroll);
      resizeObserver?.disconnect();
    };
  }, [selectedKey, navSignature, isCompact, mobileNavOpen, isCollapsed, sideNavRef, railItemsRef, railFooterRef]);

  return null;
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
  onNavigate,
  overlays,
  children,
}: {
  headingHref: string;
  publicLinks?: readonly ShellNavItem[];
  navGroups: readonly ShellNavGroup[];
  pinnedFooterNav?: ShellNavItem;
  footer: ReactNode;
  onNavigate?: (event: MouseEvent) => void;
  overlays?: ReactNode;
  children: ReactNode;
}) {
  const isCompact = useIsCompact();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const expandFocusPendingRef = useRef(false);
  const mobileToggleRef = useRef<HTMLButtonElement>(null);
  const sideNavRef = useRef<HTMLElement>(null);
  const railItemsRef = useRef<HTMLDivElement>(null);
  const railFooterRef = useRef<HTMLDivElement>(null);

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
      // The remembered collapse is the initial state, so a full load paints the rail collapsed instead of animating
      // there under a click; `useRememberedRailCollapse` still restores it when the rail appears after a narrow start.
      collapsible={!isCompact ? { hasButton: false, defaultIsCollapsed: readRailCollapsed() } : false}
      header={(
        <div className="workspace-rail-nav-scope" data-oc-nav="rail">
          <WorkspaceRailHeader
            isCompact={isCompact}
            headingHref={headingHref}
            expandFocusPendingRef={expandFocusPendingRef}
          />
        </div>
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
          data-has-pinned-nav={pinnedFooterNav ? "true" : undefined}
        >
          <RailSelectedItemAligner
            selectedKey={selectedKey}
            navSignature={navSignature}
            isCompact={isCompact}
            mobileNavOpen={mobileNavOpen}
            sideNavRef={sideNavRef}
            railItemsRef={railItemsRef}
            railFooterRef={railFooterRef}
          />
          {pinnedFooterNav && (
            <div className="workspace-rail-nav-scope" data-oc-nav="rail">
              <SideNavSection title="Workspace settings" isHeaderHidden>
                <SideNavItem
                  key={pinnedFooterNav.key}
                  label={pinnedFooterNav.label}
                  href={pinnedFooterNav.href}
                  icon={pinnedFooterNav.icon}
                  isSelected={pinnedFooterNav.isSelected}
                  className="workspace-sidebar-link"
                  onClick={onNavigate}
                />
              </SideNavSection>
            </div>
          )}
          {footer}
        </div>
      )}
    >
      <div ref={railItemsRef} className="workspace-rail-nav-scope workspace-rail-items" data-oc-nav="rail">
        {publicLinks?.map((link) => (
          <SideNavItem
            key={link.href}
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
                ? undefined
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
                icon={item.icon}
                isSelected={item.isSelected}
                className="workspace-sidebar-link"
                onClick={onNavigate}
              />
            ))}
          </SideNavSection>
        ))}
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
      {children}
      {overlays}
    </AppShell>
  );
}
