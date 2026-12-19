import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { kubernetesScreen } from "../../connector-screen/kubernetes";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function KubernetesScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="kubernetes" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={kubernetesScreen} />
  );
}
