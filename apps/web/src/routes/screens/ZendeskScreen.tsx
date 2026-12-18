import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { zendeskScreen } from "../../connector-screen/zendesk";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ZendeskScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="zendesk" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={zendeskScreen} />
  );
}
