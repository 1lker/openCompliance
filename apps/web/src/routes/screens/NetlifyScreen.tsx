import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { netlifyScreen } from "../../connector-screen/netlify";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function NetlifyScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="netlify" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={netlifyScreen} />
  );
}
