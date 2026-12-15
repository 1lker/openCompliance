import ResponsibilitiesView from "../../responsibilities/ResponsibilitiesView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ResponsibilitiesScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="responsibilities" />
    : <ResponsibilitiesView key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
