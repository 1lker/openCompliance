import ConnectorInventory from "../../connectors/ConnectorInventory";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ConnectorsScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { connectorValidateRequest } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="connectors" />
  ) : (
    <ConnectorInventory key={sessionKey} access={access} validateRequest={connectorValidateRequest}
      onAccessChange={onAccessChange} />
  );
}
