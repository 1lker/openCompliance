import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { hibobScreen } from "../../connector-screen/hibob";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function HibobScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="hibob" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={hibobScreen} />
  );
}
