import ChangeRegisterView from "../../change-records/ChangeRegisterView";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ChangeRecordsScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "participant" || access?.role === "reviewer")
    && access.workspaceId !== "demo";
  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  // Keep the register mounted across in-view URL updates (filters, paging, peek) per DESIGN.md 1.4.
  return (
    <ChangeRegisterView
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
