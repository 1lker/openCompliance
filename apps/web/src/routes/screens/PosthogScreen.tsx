import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { posthogScreen } from "../../connector-screen/posthog";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function PosthogScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="posthog" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={posthogScreen} />
  );
}
