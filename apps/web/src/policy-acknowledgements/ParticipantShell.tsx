import { AppShell } from "@astryxdesign/core/AppShell";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent, ReactNode } from "react";
import { views } from "../workspace-nav";

const participantViews = ["my-work", "assigned-policies"] as const;

export default function ParticipantShell({ workspaceId, appearanceMenu, signOutControl, view, onNavigate, children }: {
  workspaceId: string; appearanceMenu: ReactNode; signOutControl: ReactNode;
  view: (typeof participantViews)[number]; onNavigate: (event: MouseEvent) => void; children: ReactNode;
}) {
  return (
    <div className="workspace-app" onClick={onNavigate}>
      <AppShell variant="section" mobileNav={false} topNav={(
        <TopNav className="evidence-topbar" heading={<TopNavHeading heading="Open Compliance" />}
          centerContent={(
            <HStack gap={1} wrap="wrap" justify="center">
              {participantViews.map((key) => (
                <TopNavItem key={key} label={views[key].label} href={views[key].href} isSelected={view === key} />
              ))}
            </HStack>
          )}
          endContent={<HStack gap={2} wrap="wrap" vAlign="center">{appearanceMenu}{signOutControl}</HStack>} />
      )}>
        <VStack gap={4} className="evidence-page evidence-page-editorial" style={{ overflowWrap: "anywhere" }}>
          <VStack as="header" gap={1}>
            <Heading level={1}>{views[view].label}</Heading>
            <Code><bdi>{workspaceId}</bdi></Code>
          </VStack>
          {children}
        </VStack>
      </AppShell>
    </div>
  );
}
