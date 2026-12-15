import TestCatalog from "../../test-catalog/TestCatalog";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function TestsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator" && access?.role !== "reviewer") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="tests" />
    : <TestCatalog key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />;
}
