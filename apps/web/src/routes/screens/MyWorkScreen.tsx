import MyWork from "../../my-work/MyWork";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MyWorkScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  if (!access) return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="my-work" />
    : <MyWork key={sessionKey} access={access} onAccessChange={onAccessChange} />;
}
