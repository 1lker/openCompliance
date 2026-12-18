import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { anthropicScreen } from "../../connector-screen/anthropic";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AnthropicScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="anthropic" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={anthropicScreen} />
  );
}
