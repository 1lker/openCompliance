import ConnectorCoverage from "../../connector-coverage/ConnectorCoverage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ConnectorCoverageScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="connector-coverage" />
  ) : (
    <ConnectorCoverage key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange} />
  );
}
