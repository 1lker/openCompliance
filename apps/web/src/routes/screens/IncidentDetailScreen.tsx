import { useParams } from "@tanstack/react-router";
import IncidentDetailPage from "../../incidents/IncidentDetailPage";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function IncidentDetailScreen() {
  const { incidentId = "" } = useParams({ strict: false });
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  useOwnPageHeader(admitted);
  if (!admitted) return <OverviewFallback overview={overview} />;
  return (
    <IncidentDetailPage
      key={`${sessionKey}:${incidentId}`}
      access={access}
      incidentId={incidentId}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
