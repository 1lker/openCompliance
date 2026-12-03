import { AppShell } from "@astryxdesign/core/AppShell";
import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { TopNav, TopNavHeading } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

export default function ParticipantShell({
  workspaceId, appearanceMenu, signOutControl, roleSwitchMenu, isExampleWorkspace = false, children,
}: {
  workspaceId: string; appearanceMenu: ReactNode; signOutControl: ReactNode;
  roleSwitchMenu?: ReactNode; isExampleWorkspace?: boolean; children: ReactNode;
}) {
  return (
    <AppShell variant="section" mobileNav={false} topNav={(
      <TopNav className="evidence-topbar" heading={<TopNavHeading heading="Open Compliance" />}
        endContent={<HStack gap={2} wrap="wrap" vAlign="center">{roleSwitchMenu}{appearanceMenu}{signOutControl}</HStack>} />
    )}>
      <VStack gap={4} className="evidence-page evidence-page-editorial" style={{ overflowWrap: "anywhere" }}>
        <VStack as="header" gap={1}>
          <Heading level={1}>Assigned policies</Heading>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Code><bdi>{workspaceId}</bdi></Code>
            {isExampleWorkspace && <Badge variant="neutral" label="Example workspace" />}
          </HStack>
        </VStack>
        {children}
      </VStack>
    </AppShell>
  );
}
