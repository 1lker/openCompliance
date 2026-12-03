import { AppShell } from "@astryxdesign/core/AppShell";
import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import type { IconName } from "@astryxdesign/core/Icon";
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
import { useEffect, useRef, useState, type MouseEvent, type ReactNode, type RefObject } from "react";
import type { WorkspaceAccess } from "./api";
import { isRoleRestricted } from "./workspace-session/selectors";
import "./workspace-shell.css";

export const views = {
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: "/?view=evidence" },
  engagements: { label: "Audit engagements", href: "/?view=engagements" },
  findings: { label: "External findings", href: "/?view=findings" },
  controls: { label: "Controls", href: "/?view=controls" },
  "program-scope": { label: "Program scope", href: "/?view=program-scope" },
  "risk-register": { label: "Risk register", href: "/?view=risk-register" },
  "applicability-statements": { label: "Applicability", href: "/?view=applicability-statements" },
  policies: { label: "Policies", href: "/?view=policies" },
  "assigned-policies": { label: "Assigned policies", href: "/?view=assigned-policies" },
  activity: { label: "Activity", href: "/?view=activity" },
  roadmap: { label: "Roadmap", href: "/?view=roadmap" },
} as const;
type ViewKey = keyof typeof views;
type View = ViewKey | "github";
const viewIcons: Record<(typeof views)[ViewKey]["label"], IconName> = {
  Overview: "viewColumns",
  Evidence: "copy",
  "Audit engagements": "checkDouble",
  "External findings": "search",
  Controls: "wrench",
  "Program scope": "funnel",
  "Risk register": "warning",
  Applicability: "viewColumns",
  Policies: "copy",
  "Assigned policies": "check",
  Activity: "clock",
  Roadmap: "calendar",
};
const publicViewKeys: readonly ViewKey[] = ["overview", "evidence", "roadmap"];
const roleViewKeys: Record<WorkspaceAccess["role"], readonly ViewKey[]> = {
  operator: ["overview", "evidence", "engagements", "findings", "controls", "program-scope", "risk-register", "applicability-statements", "policies", "activity", "roadmap"],
  reviewer: ["overview", "evidence", "engagements", "roadmap"],
  tester: ["findings", "roadmap"],
  participant: [],
};
const roleLabels: Record<WorkspaceAccess["role"], string> = {
  operator: "Operator",
  reviewer: "Reviewer",
  tester: "Tester",
  participant: "Participant",
};
const wideViews = new Set<View>(["evidence", "engagements", "findings"]);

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
      <Heading level={1} className="workspace-page-title">{title}</Heading>
      {actions && <div className="workspace-page-actions">{actions}</div>}
    </HStack>
  );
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

function RailTopToggle({ onExpandActivate }: { onExpandActivate: () => void }) {
  const { isCollapsed } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  if (!isCollapsed || renderMode === "drawer" || renderMode === "drawer-content") return null;
  return (
    <div className="rail-collapsed-expand">
      <Tooltip content="Expand sidebar" placement="end">
        <SideNavCollapseButton size="sm" className="rail-collapse-btn" onClick={onExpandActivate}>
          <SidebarToggleIcon isCollapsed />
        </SideNavCollapseButton>
      </Tooltip>
    </div>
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
  const showInlineCollapse = !isCompact && !isCollapsed && renderMode !== "drawer" && renderMode !== "drawer-content";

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

function workspaceMonogram(workspaceId: string): string {
  return (workspaceId.trim().slice(0, 1) || "W").toUpperCase();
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
  const { isCollapsed, toggle } = useSideNavCollapse();
  const renderMode = useSideNavRenderMode();
  const isInDrawer = renderMode === "drawer" || renderMode === "drawer-content";
  const compactRail = isCollapsed && !isInDrawer;
  const monogram = workspaceMonogram(access.workspaceId);

  if (compactRail) {
    const identityLabel = `Workspace ${access.workspaceId} · ${roleLabel}`;
    return (
      <div className="workspace-rail-dock workspace-rail-dock-collapsed">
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
        <span className="workspace-monogram" aria-hidden="true">{monogram}</span>
        <div className="workspace-identity-meta">
          <Code size="inherit" className="workspace-identity-id">
            <bdi>{access.workspaceId}</bdi>
          </Code>
          <HStack gap={1.5} vAlign="center" wrap="wrap" className="workspace-identity-sub">
            <Text as="span" type="supporting" color="secondary" className="workspace-identity-caption">
              Workspace
            </Text>
            <Badge variant="neutral" label={roleLabel} className="workspace-role-badge" />
          </HStack>
        </div>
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
  const expandFocusPendingRef = useRef(false);
  const mapLinks = (keys: readonly ViewKey[]) =>
    keys.map((key) => ({
      label: views[key].label,
      href: views[key].href,
      isSelected: view === key,
    }));
  const sideNavLinks = access
    ? mapLinks(roleViewKeys[access.role].filter((key) => !isRoleRestricted(access, key)))
    : [];
  const publicLinks = mapLinks(publicViewKeys);
  const roleLabel = access ? roleLabels[access.role] : undefined;
  const headingHref = access?.role === "tester" ? views.findings.href : "/";

  const signedInSideNav = access && roleLabel ? (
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
      topContent={!isCompact ? (
        <RailTopToggle onExpandActivate={() => { expandFocusPendingRef.current = true; }} />
      ) : undefined}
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
    >
      <SideNavSection title="Workspace" className="workspace-sidebar-section">
        {sideNavLinks.map((link) => (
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
        <SideNavSection
          title="Connectors"
          className="workspace-sidebar-section workspace-sidebar-section-secondary"
        >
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
          <WorkspaceBrandMark />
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
          {publicLinks.map((link) => <TopNavItem key={link.href} {...link} onClick={onNavigate} />)}
        </HStack>
      }
      endContent={appearanceMenu}
    />
  ) : undefined;

  const pageWidthClass = access
    ? (wideViews.has(view) ? "evidence-page evidence-page-wide" : "evidence-page evidence-page-editorial")
    : "evidence-page";

  return (
    <AppShell
      className={access ? "signed-workspace" : undefined}
      height={access ? "fill" : "auto"}
      variant={access ? "elevated" : "section"}
      mobileNav={access ? { breakpoint: "lg", hasToggle: false } : false}
      sideNav={signedInSideNav}
      topNav={access ? signedInCompactTopNav : publicTopNav}
    >
      <VStack gap={access ? 5 : 6} className={pageWidthClass}>
        <WorkspacePageHeader
          title={view === "github" ? "GitHub connection"
            : view === "applicability-statements" ? "Statement of Applicability" : views[view].label}
          actions={actions}
        />
        {!access && <Divider />}
        {children}
      </VStack>
    </AppShell>
  );
}
