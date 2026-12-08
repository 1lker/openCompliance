import MicrosoftDefenderEndpointConnection from "../../microsoft-defender-endpoint-connection/MicrosoftDefenderEndpointConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function MicrosoftDefenderEndpointScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="microsoft-defender-endpoint" />
  ) : (
    <MicrosoftDefenderEndpointConnection key={sessionKey} access={access} />
  );
}
