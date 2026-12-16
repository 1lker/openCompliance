import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { sophosCentralScreen } from "../../connector-screen/sophosCentral";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SophosCentralScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="sophos-central" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={sophosCentralScreen} />
  );
}
