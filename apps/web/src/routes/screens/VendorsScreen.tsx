import VendorRegister from "../../vendors/VendorRegister";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function VendorsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  if ((access?.role !== "operator" && access?.role !== "reviewer") || access.workspaceId === "demo") {
    return <OverviewFallback overview={overview} />;
  }
  return verifyingNavigation ? (
    <WorkspacePending view="vendors" />
  ) : (
    <VendorRegister key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange} />
  );
}
