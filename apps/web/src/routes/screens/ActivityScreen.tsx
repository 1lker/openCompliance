import WorkspaceActivity from "../../activity/WorkspaceActivity";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ActivityScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="activity" />
    : <WorkspaceActivity key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
