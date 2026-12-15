import { useParams } from "@tanstack/react-router";
import AssessmentRecordPage from "../../hipaa-risk-assessment/AssessmentRecordPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function HipaaRiskAssessmentRecordScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const params = useParams({ strict: false });
  const assessmentId = typeof params.assessmentId === "string" ? params.assessmentId : "";
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="hipaa-risk-assessment" />
  ) : (
    <AssessmentRecordPage
      key={`${sessionKey}:${assessmentId}`}
      access={access}
      assessmentId={assessmentId}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
