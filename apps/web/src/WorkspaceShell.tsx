import { AppShell } from "@astryxdesign/core/AppShell";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import type { IconName } from "@astryxdesign/core/Icon";
import { MobileNavToggle } from "@astryxdesign/core/MobileNav";
import { SideNav, SideNavItem, SideNavSection } from "@astryxdesign/core/SideNav";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent, ReactNode } from "react";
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

function WorkspacePageHeader({ title, actions }: { title: string; actions?: ReactNode }) {
  return (
    <HStack as="header" gap={3} wrap="wrap" justify="between" vAlign="center" className="workspace-page-header">
      <Heading level={1}>{title}</Heading>
      {actions && <div className="workspace-page-actions">{actions}</div>}
    </HStack>
  );
}

export default function WorkspaceShell({
  view,
  access,
  appearanceMenu,
  actions,
  onNavigate,
  children,
}: {
  view: View;
  access?: WorkspaceAccess;
  appearanceMenu: ReactNode;
  actions?: ReactNode;
  onNavigate?: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const links = Object.values(views).map(({ label, href }) => ({
    label,
    href,
    isSelected: view !== "github" && views[view].href === href,
  }));
  const workspace = access
    ? `Workspace ${access.workspaceId} · ${access.role === "operator" ? "Operator" : "Reviewer"}`
    : undefined;

  return (
    <AppShell
      className={access ? "signed-workspace" : undefined}
      height={access ? "fill" : "auto"}
      variant="section"
      mobileNav={access ? { breakpoint: "lg", hasToggle: false } : false}
      sideNav={access ? (
        <SideNav aria-label="Workspace navigation" className="workspace-sidebar">
          <SideNavSection title="Workspace" isHeaderHidden className="workspace-sidebar-links">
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
        </SideNav>
      ) : undefined}
      topNav={
        <TopNav
          className="evidence-topbar"
          heading={<TopNavHeading heading="Open Compliance" subheading={workspace} />}
          centerContent={access ? undefined : (
            <HStack gap={1} wrap="wrap" justify="center" className="workspace-nav-links">
              {links.map((link) => <TopNavItem key={link.href} {...link} onClick={onNavigate} />)}
            </HStack>
          )}
          endContent={access ? (
            <HStack gap={2} wrap="wrap" justify="end" vAlign="center" className="workspace-top-actions">
              {appearanceMenu}
              <Tooltip content="Open navigation" placement="below">
                <MobileNavToggle />
              </Tooltip>
            </HStack>
          ) : appearanceMenu}
        />
      }
    >
      <VStack gap={6} className="evidence-page">
        <WorkspacePageHeader title={view === "github" ? "GitHub connection" : views[view].label} actions={actions} />
        {!access && <Divider />}
        {children}
      </VStack>
    </AppShell>
  );
}
