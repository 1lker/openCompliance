import ProcessingActivitiesPage from "../../processing-activities/ProcessingActivitiesPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProcessingActivitiesScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") {
    return <OverviewFallback overview={overview} />;
  }
  return verifyingNavigation ? (
    <WorkspacePending view="processing-activities" />
  ) : (
    <ProcessingActivitiesPage
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
