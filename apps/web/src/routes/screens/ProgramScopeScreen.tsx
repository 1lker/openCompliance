import ProgramScope from "../../program-scope/ProgramScope";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProgramScopeScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="program-scope" />
    : <ProgramScope key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
