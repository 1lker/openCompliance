import { parseVendorRoute } from "../../vendors/route";
import VendorRegister from "../../vendors/VendorRegister";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function VendorsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  const hasVendorRecord = parseVendorRoute(search).vendorId !== null;
  useOwnPageHeader(admitted && !verifyingNavigation && hasVendorRecord);
  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  return verifyingNavigation ? (
    <WorkspacePending view="vendors" />
  ) : (
    <VendorRegister key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange} />
  );
}
