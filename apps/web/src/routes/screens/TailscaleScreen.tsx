import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { tailscaleScreen } from "../../connector-screen/tailscale";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function TailscaleScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="tailscale" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={tailscaleScreen} />
  );
}
