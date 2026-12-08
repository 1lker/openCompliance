import AzureDevOpsConnection from "../../azure-devops-connection/AzureDevOpsConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AzureDevOpsScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="azure-devops" />
  ) : (
    <AzureDevOpsConnection key={sessionKey} access={access} />
  );
}
