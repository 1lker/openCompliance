import { ProwlerScansPage } from "../../prowler-scans/ProwlerScansPage";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProwlerScansScreen() {
  const { access, sessionKey, search, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  if (!admitted) return <OverviewFallback overview={overview} />;
  return (
    <ProwlerScansPage
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
