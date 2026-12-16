import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { qualysVmdrScreen } from "../../connector-screen/qualysVmdr";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function QualysVmdrScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="qualys-vmdr" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={qualysVmdrScreen} />
  );
}
