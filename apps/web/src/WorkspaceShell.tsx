import { AppShell } from "@astryxdesign/core/AppShell";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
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
import AboutButton from "./about/AboutButton";
import type { WorkspaceAccess } from "./api";
import ExampleWorkspaceTag from "./example-roles/ExampleWorkspaceTag";
import { providerOfScreen } from "./connectors/providerDisplay";
import { useExampleIdentity } from "./example-roles/useExampleRoster";
import { workspaceHref } from "./routes/paths";
import type { MarkRef } from "./ui/marks/manifest";
import { PageHeaderActions, PageWithHeader } from "./ui/PageHeader";
import {
  publicViewKeys,
  resolveWorkflowNavGroups,
  roleLabels,
  startHref,
  viewIcons,
  viewLabel,
  views,
  workflowNavGroups,
  type View,
} from "./workspace-nav";
import { useDocumentTitle } from "./ui/documentTitle";
import "./workspace-shell.css";

export { resolveWorkflowNavGroups, views, workflowNavGroups };

const compactNavQuery = "(width < 1024px)";

function useIsCompactNav() {
  const [compact, setCompact] = useState(() =>
    typeof window !== "undefined" && window.matchMedia(compactNavQuery).matches,
  );

  useEffect(() => {
    const media = window.matchMedia(compactNavQuery);
    const update = () => setCompact(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);

  return compact;
}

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

/** This device remembers a collapsed rail across reloads, as it remembers Appearance. */
const railCollapsedKey = "open-compliance.rail-collapsed";

function readRailCollapsed(): boolean {
  try {
    return window.localStorage.getItem(railCollapsedKey) === "true";
  } catch {
    return false;
  }
}

/** Collapses the desktop rail before its first paint when this device last left it collapsed, and remembers each change. */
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

function workspaceMonogram(label: string): string {
  const initials = label.trim().split(/\s+/).slice(0, 2).map((word) => word.slice(0, 1)).join("");
  return (initials || "W").toUpperCase();
}

function WorkspaceRailDock({
  access,
  roleLabel,
  appearanceMenu,
  collapsedAppearanceMenu,
  signOutControl,
  collapsedSignOutControl,
  roleSwitchMenu,
  collapsedRoleSwitchMenu,
}: {
  access: WorkspaceAccess;
  roleLabel: string;
  appearanceMenu: ReactNode;
  collapsedAppearanceMenu: ReactNode;
  signOutControl: ReactNode;
  collapsedSignOutControl: ReactNode;
  roleSwitchMenu?: ReactNode;
  collapsedRoleSwitchMenu?: ReactNode;
}) {
  const { isCollapsed, toggle } = useSideNavCollapse();
  const { isExampleWorkspace, displayName } = useExampleIdentity(access);
  const renderMode = useSideNavRenderMode();
  const isInDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const compactRail = isCollapsed && !isInDrawer;
  const primaryLabel = displayName ?? roleLabel;
  const monogram = workspaceMonogram(primaryLabel);

  if (compactRail) {
    const identityLabel = [primaryLabel, displayName && roleLabel, isExampleWorkspace && "Example workspace"]
      .filter(Boolean)
      .join(" · ");
    return (
      <VStack gap={1.5} hAlign="center" className="workspace-rail-dock workspace-rail-dock-collapsed">
        <Tooltip content={identityLabel} placement="end">
          <Button
            variant="ghost"
            size="sm"
            label={identityLabel}
            className="workspace-collapsed-monogram"
            onClick={toggle}
          >
            <span aria-hidden="true">{monogram}</span>
          </Button>
        </Tooltip>
        {isExampleWorkspace && collapsedRoleSwitchMenu}
        {collapsedAppearanceMenu}
        <AboutButton layout="collapsed" />
        {collapsedSignOutControl}
      </VStack>
    );
  }

  return (
    <VStack
      gap={2}
      className="workspace-rail-dock"
      data-in-drawer={isInDrawer ? "true" : undefined}
    >
      <HStack gap={2} vAlign="center" className="workspace-identity-row">
        <span className="workspace-monogram" aria-hidden="true">
          {monogram}
        </span>
        <VStack gap={0.5} className="workspace-identity-meta">
          <Text type="label" weight="semibold" className="workspace-identity-name">
            <bdi>{primaryLabel}</bdi>
          </Text>
          {displayName && <Text type="supporting">{roleLabel}</Text>}
          {isExampleWorkspace && <ExampleWorkspaceTag />}
        </VStack>
      </HStack>
      <VStack gap={0.5} className="workspace-rail-utilities">
        {isExampleWorkspace && roleSwitchMenu && <HStack className="workspace-rail-utility">{roleSwitchMenu}</HStack>}
        <HStack className="workspace-rail-utility">{appearanceMenu}</HStack>
        <HStack gap={0.5}>
          <AboutButton layout="rail" />
          {signOutControl}
        </HStack>
      </VStack>
    </VStack>
  );
}

/** The dock of the read-only shell no one is signed in to: Appearance and About, no identity and no Sign out. */
function PublicRailDock({ appearanceMenu, collapsedAppearanceMenu }: { appearanceMenu: ReactNode; collapsedAppearanceMenu: ReactNode }) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const isInDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  if (isCollapsed && !isInDrawer) {
    return (
      <VStack gap={1.5} hAlign="center" className="workspace-rail-dock workspace-rail-dock-collapsed">
        {collapsedAppearanceMenu}
        <AboutButton layout="collapsed" />
      </VStack>
    );
  }
  return (
    <VStack gap={0.5} className="workspace-rail-dock workspace-rail-utilities" data-in-drawer={isInDrawer ? "true" : undefined}>
      <HStack className="workspace-rail-utility">{appearanceMenu}</HStack>
      <AboutButton layout="rail" />
    </VStack>
  );
}

export default function WorkspaceShell({
  view,
  access,
  appearanceMenu,
  railAppearanceMenu,
  collapsedAppearanceMenu,
  signOutControl,
  collapsedSignOutControl,
  roleSwitchMenu,
  collapsedRoleSwitchMenu,
  actions,
  description,
  hasOwnHeader = false,
  onNavigate,
  children,
}: {
  view: View;
  access?: WorkspaceAccess;
  appearanceMenu: ReactNode;
  railAppearanceMenu?: ReactNode;
  collapsedAppearanceMenu?: ReactNode;
  signOutControl?: ReactNode;
  collapsedSignOutControl?: ReactNode;
  roleSwitchMenu?: ReactNode;
  collapsedRoleSwitchMenu?: ReactNode;
  actions?: ReactNode;
  description?: string;
  /** The content renders its own PageHeader, as a record detail does with the record's name as its title. */
  hasOwnHeader?: boolean;
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const isCompact = useIsCompactNav();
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

  const navGroups = access ? resolveWorkflowNavGroups(access, view) : [];
  const publicLinks = publicViewKeys.map((key) => ({
    key,
    label: views[key].label,
    href: views[key].href,
    isSelected: view === key,
  }));
  const roleLabel = access ? roleLabels[access.role] : undefined;
  const headingHref = access ? startHref(access) : "/";

  const sideNav = (
    <SideNav
      aria-label="Workspace navigation"
      className="workspace-sidebar"
      collapsible={!isCompact ? { hasButton: false } : false}
      header={
        <WorkspaceRailHeader
          isCompact={isCompact}
          headingHref={headingHref}
          expandFocusPendingRef={expandFocusPendingRef}
        />
      }
      topContent={
        !isCompact ? (
          <RailTopToggle
            onExpandActivate={() => {
              expandFocusPendingRef.current = true;
            }}
          />
        ) : undefined
      }
      footer={access && roleLabel ? (
        <WorkspaceRailDock
          access={access}
          roleLabel={roleLabel}
          appearanceMenu={railAppearanceMenu ?? appearanceMenu}
          collapsedAppearanceMenu={collapsedAppearanceMenu ?? appearanceMenu}
          signOutControl={signOutControl}
          collapsedSignOutControl={collapsedSignOutControl ?? signOutControl}
          roleSwitchMenu={roleSwitchMenu}
          collapsedRoleSwitchMenu={collapsedRoleSwitchMenu}
        />
      ) : (
        <PublicRailDock
          appearanceMenu={railAppearanceMenu ?? appearanceMenu}
          collapsedAppearanceMenu={collapsedAppearanceMenu ?? appearanceMenu}
        />
      )}
    >
      {!access && publicLinks.map((link) => (
        <SideNavItem
          key={link.href}
          label={link.label}
          href={link.href}
          icon={viewIcons[link.key]}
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

  const compactTopNav =
    isCompact ? (
      <TopNav
        className="evidence-topbar workspace-compact-topbar"
        heading={
          <HStack gap={2} vAlign="center" className="workspace-compact-heading">
            <WorkspaceBrandMark />
            <Text as="span" type="label" weight="semibold" className="workspace-compact-app">
              Open Compliance
            </Text>
          </HStack>
        }
        endContent={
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
        }
      />
    ) : undefined;

  const title = view === "github" ? "GitHub connection" : viewLabel(view, access);
  useDocumentTitle(title);

  const provider = providerOfScreen(workspaceHref(view));
  const mark: MarkRef | undefined = provider ? { kind: "connector", id: provider } : undefined;

  return (
    <AppShell
      className="signed-workspace"
      height="fill"
      variant="elevated"
      mobileNav={{ breakpoint: "lg", hasToggle: false, onOpenChange: handleMobileNavOpenChange }}
      sideNav={sideNav}
      topNav={compactTopNav}
    >
      <VStack gap={5} className="evidence-page">
        <PageWithHeader header={hasOwnHeader ? undefined : { title, mark, description }}>
          {actions && <PageHeaderActions>{actions}</PageHeaderActions>}
          {children}
        </PageWithHeader>
      </VStack>
    </AppShell>
  );
}
