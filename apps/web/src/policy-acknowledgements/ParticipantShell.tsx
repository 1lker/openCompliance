import { AppShell } from "@astryxdesign/core/AppShell";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TopNav, TopNavHeading, TopNavItem } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { MouseEvent, ReactNode } from "react";
import AboutButton from "../about/AboutButton";
import type { WorkspaceAccess } from "../api";
import ExampleWorkspaceTag from "../example-roles/ExampleWorkspaceTag";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { PageHeader } from "../ui/PageHeader";
import { views } from "../workspace-nav";
import type { ParticipantRestrictedView } from "../workspace-session/useWorkspaceSession";

const participantViews = ["my-work", "assigned-policies"] as const;

/** A participant's own two views, or a connector screen they were turned away from: it heads the page and marks neither of theirs. */
type ParticipantShellView = (typeof participantViews)[number] | ParticipantRestrictedView;

export default function ParticipantShell({
  access, appearanceMenu, signOutControl, roleSwitchMenu, view, description, onNavigate, children,
}: {
  access: WorkspaceAccess; appearanceMenu: ReactNode; signOutControl: ReactNode; roleSwitchMenu?: ReactNode;
  view: ParticipantShellView; description?: string; onNavigate: (event: MouseEvent) => void;
  children: ReactNode;
}) {
  const { isExampleWorkspace, displayName } = useExampleIdentity(access);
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
          endContent={<HStack gap={2} wrap="wrap" vAlign="center" className="participant-top-actions">{isExampleWorkspace && roleSwitchMenu}{appearanceMenu}<AboutButton layout="topbar" />{signOutControl}</HStack>} />
      )}>
        <VStack gap={4} className="evidence-page" style={{ overflowWrap: "anywhere" }}>
          <VStack gap={1}>
            <PageHeader title={views[view].label} description={description} />
            {isExampleWorkspace && (
              <HStack gap={2} wrap="wrap" vAlign="center">
                {displayName && <Text type="supporting">{displayName}</Text>}
                <ExampleWorkspaceTag />
              </HStack>
            )}
          </VStack>
          {children}
        </VStack>
      </AppShell>
    </div>
  );
}
