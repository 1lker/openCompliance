import AuditEngagements from "../../AuditEngagements";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EngagementsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { engagementCreateRequest } = useShellActions();
  if (!access) return <OverviewFallback overview={overview} />;
  return (
    <AuditEngagements
      key={sessionKey}
      access={access}
      search={search}
      verifyingNavigation={verifyingNavigation}
      createRequest={engagementCreateRequest}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
