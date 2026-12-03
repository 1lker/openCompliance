import { useContext } from "react";
import MembersView from "../../members/MembersView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { MemberAddRequestContext, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MembersScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const addRequest = useContext(MemberAddRequestContext);
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="members" />
    : <MembersView key={sessionKey} access={access} addRequest={addRequest} onAccessChange={onAccessChange} />;
}
