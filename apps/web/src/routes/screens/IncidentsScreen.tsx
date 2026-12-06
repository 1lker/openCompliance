import IncidentsRegister from "../../incidents/IncidentsRegister";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function IncidentsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  if (!admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="incidents" />
  ) : (
    <IncidentsRegister
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
