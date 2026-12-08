import CrowdStrikeFalconConnection from "../../crowdstrike-falcon-connection/CrowdStrikeFalconConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function CrowdStrikeFalconScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="crowdstrike-falcon" />
  ) : (
    <CrowdStrikeFalconConnection key={sessionKey} access={access} />
  );
}
