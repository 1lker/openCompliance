import AssetsPage from "../../assets/AssetsPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AssetsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="assets" />
  ) : (
    <AssetsPage key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange} />
  );
}
