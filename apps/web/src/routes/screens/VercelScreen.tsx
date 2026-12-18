import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { vercelScreen } from "../../connector-screen/vercel";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function VercelScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="vercel" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={vercelScreen} />
  );
}
