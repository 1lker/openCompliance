import { AppShell } from "@astryxdesign/core/AppShell";
import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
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
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type MouseEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "./api";
import "./workspace-shell.css";

export const views = {
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: "/?view=evidence" },
  roadmap: { label: "Roadmap", href: "/?view=roadmap" },
} as const;
type View = keyof typeof views | "github";
const viewIcons: Record<(typeof views)[keyof typeof views]["label"], IconName> = {
  Overview: "viewColumns",
  Evidence: "copy",
  Roadmap: "calendar",
};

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

function WorkspacePageHeader({ title, actions }: { title: string; actions?: ReactNode }) {
  return (
    <HStack as="header" gap={3} wrap="wrap" justify="between" vAlign="center" className="workspace-page-header">
      <Heading level={1}>{title}</Heading>
      {actions && <div className="workspace-page-actions">{actions}</div>}
    </HStack>
  );
}

function WorkspaceBrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <span
      className={compact ? "workspace-brand-mark workspace-brand-mark-compact" : "workspace-brand-mark"}
      aria-hidden="true"
    >
      <Icon icon="checkDouble" size={compact ? "xsm" : "sm"} />
    </span>
  );
}

function CollapsedRailExpandButton() {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  if (!isCollapsed || renderMode === "drawer" || renderMode === "drawer-content") return null;
  return <SideNavCollapseButton />;
}

function WorkspaceRailDock({
  access,
  roleLabel,
  appearanceMenu,
  collapsedAppearanceMenu,
  signOutControl,
  collapsedSignOutControl,
}: {
  access: WorkspaceAccess;
  roleLabel: string;
  appearanceMenu: ReactNode;
  collapsedAppearanceMenu: ReactNode;
  signOutControl: ReactNode;
  collapsedSignOutControl: ReactNode;
}) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const isInDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const compactRail = isCollapsed && !isInDrawer;

  if (compactRail) {
    return (
      <div className="workspace-rail-dock workspace-rail-dock-collapsed">
        {collapsedAppearanceMenu}
        {collapsedSignOutControl}
      </div>
    );
  }

  return (
    <div
      className="workspace-rail-dock"
      data-in-drawer={isInDrawer ? "true" : undefined}
    >
      <div className="workspace-identity-card">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Text as="span" type="supporting" color="secondary" weight="medium">Workspace</Text>
          <Badge variant="neutral" label={roleLabel} className="workspace-role-badge" />
        </HStack>
        <Code size="inherit" className="workspace-identity-id">
          <bdi>{access.workspaceId}</bdi>
        </Code>
      </div>
      <div className="workspace-rail-utilities">
        <div className="workspace-rail-utility">{appearanceMenu}</div>
        {signOutControl}
      </div>
    </div>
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
  actions,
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
  actions?: ReactNode;
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const isCompact = useIsCompactNav();
  const links = Object.values(views).map(({ label, href }) => ({
    label,
    href,
    isSelected: view !== "github" && views[view].href === href,
  }));
  const roleLabel = access
    ? (access.role === "operator" ? "Operator" : "Reviewer")
    : undefined;

  const signedInSideNav = access && roleLabel ? (
    <SideNav
      aria-label="Workspace navigation"
      className="workspace-sidebar"
      collapsible={!isCompact ? { hasButton: false } : false}
      header={
        <SideNavHeading
          icon={<WorkspaceBrandMark />}
          heading="Open Compliance"
          headingHref="/"
          headerEndContent={!isCompact ? <SideNavCollapseButton /> : undefined}
          className="workspace-rail-heading"
        />
      }
      footer={
        <WorkspaceRailDock
          access={access}
          roleLabel={roleLabel}
          appearanceMenu={railAppearanceMenu ?? appearanceMenu}
          collapsedAppearanceMenu={collapsedAppearanceMenu ?? appearanceMenu}
          signOutControl={signOutControl}
          collapsedSignOutControl={collapsedSignOutControl ?? signOutControl}
        />
      }
      footerIcons={!isCompact ? <CollapsedRailExpandButton /> : undefined}
    >
      <SideNavSection title="Workspace" className="workspace-sidebar-section">
        {links.map((link) => (
          <SideNavItem
            key={link.href}
            {...link}
            icon={viewIcons[link.label]}
            className="workspace-sidebar-link"
            onClick={onNavigate}
          />
        ))}
      </SideNavSection>
      {access.role === "operator" && (
        <SideNavSection title="Connections" className="workspace-sidebar-section">
          <SideNavItem
            label="GitHub connection"
            href="/?view=github"
            icon="wrench"
            isSelected={view === "github"}
            className="workspace-sidebar-link"
            onClick={onNavigate}
          />
        </SideNavSection>
      )}
    </SideNav>
  ) : undefined;

  const signedInCompactTopNav = access && isCompact ? (
    <TopNav
      className="evidence-topbar workspace-compact-topbar"
      heading={
        <div className="workspace-compact-heading">
          <WorkspaceBrandMark compact />
          <Text as="span" type="label" weight="semibold" className="workspace-compact-app">
            Open Compliance
          </Text>
        </div>
      }
      endContent={
        <HStack gap={1} wrap="wrap" justify="end" vAlign="center" className="workspace-top-actions">
          <Tooltip content="Open navigation" placement="below">
            <MobileNavToggle />
          </Tooltip>
        </HStack>
      }
    />
  ) : undefined;

  const publicTopNav = !access ? (
    <TopNav
      className="evidence-topbar"
      heading={<TopNavHeading heading="Open Compliance" />}
      centerContent={
        <HStack gap={1} wrap="wrap" justify="center" className="workspace-nav-links">
          {links.map((link) => <TopNavItem key={link.href} {...link} onClick={onNavigate} />)}
        </HStack>
      }
      endContent={appearanceMenu}
    />
  ) : undefined;

  return (
    <AppShell
      className={access ? "signed-workspace" : undefined}
      height={access ? "fill" : "auto"}
      variant={access ? "elevated" : "section"}
      mobileNav={access ? { breakpoint: "lg", hasToggle: false } : false}
      sideNav={signedInSideNav}
      topNav={access ? signedInCompactTopNav : publicTopNav}
    >
      <VStack gap={6} className="evidence-page">
        <WorkspacePageHeader title={view === "github" ? "GitHub connection" : views[view].label} actions={actions} />
        {!access && <Divider />}
        {children}
      </VStack>
    </AppShell>
  );
}
