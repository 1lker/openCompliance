import { AppShell } from "@astryxdesign/core/AppShell";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { SideNav, SideNavItem } from "@astryxdesign/core/SideNav";
import { Text } from "@astryxdesign/core/Text";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "./api";

export const views = {
  overview: { label: "Overview", href: "/" },
  evidence: { label: "Evidence", href: "/?view=evidence" },
  roadmap: { label: "Roadmap", href: "/?view=roadmap" },
} as const;
type View = keyof typeof views | "github";

export default function WorkspaceShell({
  view,
  access,
  appearanceMenu,
  children,
}: {
  view: View;
  access?: WorkspaceAccess;
  appearanceMenu: ReactNode;
  children: ReactNode;
}) {
  const links = Object.values(views).map(({ label, href }) => ({
    label,
    href,
    isSelected: view !== "github" && views[view].href === href,
  }));

  return (
    <AppShell
      height={access ? "fill" : "auto"}
      variant="section"
      mobileNav={access ? { breakpoint: "lg" } : false}
      sideNav={access ? (
        <SideNav
          aria-label="Workspace navigation"
          className="workspace-sidebar"
          topContent={
            <VStack gap={1} className="workspace-sidebar-identity">
              <Text type="supporting" color="secondary">Workspace</Text>
              <Text type="label" weight="semibold"><bdi>{access.workspaceId}</bdi></Text>
              <Text type="supporting" color="secondary">
                {access.role === "operator" ? "Operator" : "Reviewer"}
              </Text>
            </VStack>
          }
        >
          {links.map((link) => <SideNavItem key={link.href} {...link} />)}
        </SideNav>
      ) : undefined}
      topNav={
        <TopNav
          className="evidence-topbar"
          heading={<TopNavHeading heading="Open Compliance" />}
          centerContent={access ? undefined : (
            <HStack gap={1} wrap="wrap" justify="center" className="workspace-nav-links">
              {links.map((link) => <TopNavItem key={link.href} {...link} />)}
            </HStack>
          )}
          endContent={appearanceMenu}
        />
      }
    >
      <VStack gap={6} className="evidence-page">
        <Heading level={1}>{view === "github" ? "GitHub connection" : views[view].label}</Heading>
        <Divider />
        {children}
      </VStack>
    </AppShell>
  );
}
