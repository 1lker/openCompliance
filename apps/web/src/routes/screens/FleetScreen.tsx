import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { fleetScreen } from "../../connector-screen/fleet";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function FleetScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="fleet" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={fleetScreen} />
  );
}
