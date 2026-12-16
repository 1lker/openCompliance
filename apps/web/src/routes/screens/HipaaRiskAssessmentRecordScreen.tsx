import { useParams } from "@tanstack/react-router";
import AssessmentRecordPage from "../../hipaa-risk-assessment/AssessmentRecordPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { isRoleRestricted } from "../../workspace-session/selectors";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function HipaaRiskAssessmentRecordScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const params = useParams({ strict: false });
  const assessmentId = typeof params.assessmentId === "string" ? params.assessmentId : "";
  const admitted = access !== undefined && !isRoleRestricted(access, "hipaa-risk-assessment");
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!access || !admitted) return <OverviewFallback overview={overview} />;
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
