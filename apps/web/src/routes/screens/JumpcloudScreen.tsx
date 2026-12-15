import JumpcloudConnection from "../../jumpcloud-connection/JumpcloudConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function JumpcloudScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="jumpcloud" />
  ) : (
    <JumpcloudConnection key={sessionKey} access={access} />
  );
}
