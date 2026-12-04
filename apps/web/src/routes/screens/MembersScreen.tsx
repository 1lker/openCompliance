import MembersView from "../../members/MembersView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MembersScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { memberAddRequest } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="members" />
    : <MembersView key={sessionKey} access={access} addRequest={memberAddRequest} onAccessChange={onAccessChange} />;
}
