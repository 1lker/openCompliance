import AuditEngagements from "../../AuditEngagements";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EngagementsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { engagementCreateRequested, onEngagementCreateHandled } = useShellActions();
  if (!access) return <OverviewFallback overview={overview} />;
  return (
    <AuditEngagements
      key={sessionKey}
      access={access}
      search={search}
      verifyingNavigation={verifyingNavigation}
      createRequested={engagementCreateRequested}
      onCreateRequestHandled={onEngagementCreateHandled}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
