import ProgramProfileView from "../../program-profile/ProgramProfileView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProgramProfileScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="program-profile" />
    : <ProgramProfileView key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
