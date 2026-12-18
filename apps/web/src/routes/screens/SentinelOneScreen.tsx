import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { sentineloneScreen } from "../../connector-screen/sentinelone";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SentinelOneScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="sentinelone" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={sentineloneScreen} />
  );
}
