import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { notionScreen } from "../../connector-screen/notion";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function NotionScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="notion" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={notionScreen} />
  );
}
