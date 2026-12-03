import { AppShell } from "@astryxdesign/core/AppShell";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { TopNav, TopNavHeading } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

export default function ParticipantShell({ workspaceId, appearanceMenu, signOutControl, children }: {
  workspaceId: string; appearanceMenu: ReactNode; signOutControl: ReactNode; children: ReactNode;
}) {
  return (
    <AppShell variant="section" mobileNav={false} topNav={(
      <TopNav className="evidence-topbar" heading={<TopNavHeading heading="Open Compliance" />}
        endContent={<HStack gap={2} wrap="wrap" vAlign="center">{appearanceMenu}{signOutControl}</HStack>} />
    )}>
      <VStack gap={4} className="evidence-page evidence-page-editorial" style={{ overflowWrap: "anywhere" }}>
        <VStack as="header" gap={1}>
          <Heading level={1}>Assigned policies</Heading>
          <Code><bdi>{workspaceId}</bdi></Code>
        </VStack>
        {children}
      </VStack>
    </AppShell>
  );
}
