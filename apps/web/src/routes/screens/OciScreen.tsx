import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { ociScreen } from "../../connector-screen/oci";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function OciScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="oci" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={ociScreen} />
  );
}
