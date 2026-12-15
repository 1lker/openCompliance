import AssessmentsPage from "../../hipaa-risk-assessment/AssessmentsPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function HipaaRiskAssessmentScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="hipaa-risk-assessment" />
  ) : (
    <AssessmentsPage key={sessionKey} access={access} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
  );
}
