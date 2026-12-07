import { useParams } from "@tanstack/react-router";
import ProcessingActivityRecordPage from "../../processing-activities/ProcessingActivityRecordPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProcessingActivityRecordScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const params = useParams({ strict: false }) as { activityId?: string };
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  if (verifyingNavigation || !params.activityId) {
    return <WorkspacePending view="processing-activities" />;
  }
  return (
    <ProcessingActivityRecordPage
      key={`${sessionKey}:${params.activityId}`}
      access={access}
      activityId={params.activityId}
      search={search}
      onAccessChange={onAccessChange}
    />
  );
}
