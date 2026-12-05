import ExternalFindings from "../../ExternalFindings";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function FindingsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return (
    <ExternalFindings
      key={sessionKey}
      access={access}
      search={search}
      verifyingNavigation={verifyingNavigation}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
