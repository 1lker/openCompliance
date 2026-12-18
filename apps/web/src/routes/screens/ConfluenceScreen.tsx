import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { confluenceScreen } from "../../connector-screen/confluence";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ConfluenceScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="confluence" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={confluenceScreen} />
  );
}
