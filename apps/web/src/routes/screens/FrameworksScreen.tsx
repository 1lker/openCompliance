import FrameworkPacks from "../../framework-packs/FrameworkPacks";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function FrameworksScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="frameworks" />
  ) : (
    <FrameworkPacks key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange} />
  );
}
