import { AppShell } from "@astryxdesign/core/AppShell";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TopNav, TopNavHeading } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ExampleWorkspaceTag from "../example-roles/ExampleWorkspaceTag";
import { useExampleIdentity } from "../example-roles/useExampleRoster";

export default function ParticipantShell({ access, appearanceMenu, signOutControl, roleSwitchMenu, children }: {
  access: WorkspaceAccess; appearanceMenu: ReactNode; signOutControl: ReactNode; roleSwitchMenu?: ReactNode; children: ReactNode;
}) {
  const { isExampleWorkspace, displayName } = useExampleIdentity(access);
  return (
    <AppShell variant="section" mobileNav={false} topNav={(
      <TopNav className="evidence-topbar" heading={<TopNavHeading heading="Open Compliance" />}
        endContent={<HStack gap={2} wrap="wrap" vAlign="center" className="participant-top-actions">{isExampleWorkspace && roleSwitchMenu}{appearanceMenu}{signOutControl}</HStack>} />
    )}>
      <VStack gap={4} className="evidence-page evidence-page-editorial" style={{ overflowWrap: "anywhere" }}>
        <VStack as="header" gap={1}>
          <Heading level={1}>Assigned policies</Heading>
          <HStack gap={2} wrap="wrap" vAlign="center">
            {displayName && <Text type="supporting">{displayName}</Text>}
            {isExampleWorkspace ? <ExampleWorkspaceTag /> : <Text type="supporting"><bdi>{access.workspaceId}</bdi></Text>}
          </HStack>
        </VStack>
        {children}
      </VStack>
    </AppShell>
  );
}
