import AuditEngagements from "../../AuditEngagements";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EngagementsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return (
    <AuditEngagements
      key={sessionKey}
      access={access}
      search={search}
      verifyingNavigation={verifyingNavigation}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
