import MigrationsView from "../../migrations/MigrationsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MigrationsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="migrations" />
  ) : (
    <MigrationsView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
