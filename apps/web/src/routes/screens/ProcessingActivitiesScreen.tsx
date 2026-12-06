import ProcessingActivitiesPage from "../../processing-activities/ProcessingActivitiesPage";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProcessingActivitiesScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator" || access.workspaceId === "demo") {
    return <OverviewFallback overview={overview} />;
  }
  return (
    <ProcessingActivitiesPage
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
