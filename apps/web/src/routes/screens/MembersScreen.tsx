import MembersView from "../../members/MembersView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MembersScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { memberAddRequested, onMemberAddHandled } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="members" />
    : (
      <MembersView
        key={sessionKey}
        access={access}
        search={search}
        addRequested={memberAddRequested}
        onAddHandled={onMemberAddHandled}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
}
