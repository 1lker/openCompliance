import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { openaiScreen } from "../../connector-screen/openai";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function OpenaiScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="openai" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={openaiScreen} />
  );
}
