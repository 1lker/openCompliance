import IncidentsRegister from "../../incidents/IncidentsRegister";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function IncidentsScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  if (!admitted) return <OverviewFallback overview={overview} />;
  // Keep the register mounted across in-view filter/page/peek URL updates (DESIGN.md 1.4 & Retry keeping rows);
  // `key={sessionKey}` still resets cleanly whenever workspace, member, role, or capabilities change.
  return (
    <IncidentsRegister
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
