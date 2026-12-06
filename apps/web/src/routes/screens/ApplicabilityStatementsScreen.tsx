import ApplicabilityStatements from "../../applicability-statements/ApplicabilityStatements";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ApplicabilityStatementsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="applicability-statements" />
    : <ApplicabilityStatements key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />;
}
