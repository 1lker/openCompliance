import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { tenableVmScreen } from "../../connector-screen/tenableVm";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function TenableVmScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="tenable-vm" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={tenableVmScreen} />
  );
}
