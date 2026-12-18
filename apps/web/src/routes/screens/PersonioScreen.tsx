import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { personioScreen } from "../../connector-screen/personio";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function PersonioScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="personio" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={personioScreen} />
  );
}
