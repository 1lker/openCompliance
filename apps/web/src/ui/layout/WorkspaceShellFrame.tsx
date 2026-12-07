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
import { useCallback, useEffect, useLayoutEffect, useRef, type MouseEvent, type ReactNode, type RefObject } from "react";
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

/**
 * Shared workspace shell frame (LAYOUT-SPEC §2 "The shell" and Q4):
 * `AppShell` keeps `contentPadding={0}` ([T:shell-side-nav:190]), collapses the SideNav rail
 * at `breakpoint: "lg"` (1024 px, Q4), and renders the active route's `Page` directly with no outer wrapper.
 */
export function WorkspaceShellFrame({
  headingHref,
  publicLinks,
  navGroups,
  footer,
  onNavigate,
  overlays,
  children,
}: {
  headingHref: string;
  publicLinks?: readonly ShellNavItem[];
  navGroups: readonly ShellNavGroup[];
  footer: ReactNode;
  onNavigate?: (event: MouseEvent) => void;
  overlays?: ReactNode;
  children: ReactNode;
}) {
  const isCompact = useIsCompact();
  const expandFocusPendingRef = useRef(false);
  const mobileToggleRef = useRef<HTMLButtonElement>(null);

  const handleMobileNavOpenChange = useCallback((open: boolean) => {
    if (open) return;
    window.setTimeout(() => {
      if (document.activeElement === null || document.activeElement === document.body) {
        mobileToggleRef.current?.focus();
      }
    }, 280);
  }, []);

  const sideNav = (
    <SideNav
      aria-label="Workspace navigation"
      className="workspace-sidebar"
      collapsible={!isCompact ? { hasButton: false } : false}
      header={(
        <WorkspaceRailHeader
          isCompact={isCompact}
          headingHref={headingHref}
          expandFocusPendingRef={expandFocusPendingRef}
        />
      )}
      topContent={!isCompact ? (
        <RailTopToggle
          onExpandActivate={() => {
            expandFocusPendingRef.current = true;
          }}
        />
      ) : undefined}
      footer={footer}
    >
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
          className={
            index === 0
              ? "workspace-sidebar-section"
              : "workspace-sidebar-section workspace-sidebar-section-grouped"
          }
        >
          {group.items.map((item) => (
            <SideNavItem
              key={item.href}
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
