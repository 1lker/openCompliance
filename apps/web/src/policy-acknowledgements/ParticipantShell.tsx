import { AppShell } from "@astryxdesign/core/AppShell";
import { HStack } from "@astryxdesign/core/HStack";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent, ReactNode } from "react";
import { PageHeader } from "../ui/PageHeader";
import { views } from "../workspace-nav";

const participantViews = ["my-work", "assigned-policies"] as const;

export default function ParticipantShell({ appearanceMenu, signOutControl, view, description, onNavigate, children }: {
  appearanceMenu: ReactNode; signOutControl: ReactNode; view: (typeof participantViews)[number];
  description?: string; onNavigate: (event: MouseEvent) => void; children: ReactNode;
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
          <PageHeader title={views[view].label} description={description} />
          {children}
        </VStack>
      </AppShell>
    </div>
  );
}
