import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { sentryScreen } from "../../connector-screen/sentry";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SentryScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="sentry" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={sentryScreen} />
  );
}
