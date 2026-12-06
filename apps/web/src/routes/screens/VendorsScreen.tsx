import { parseVendorRoute } from "../../vendors/route";
import VendorRegister from "../../vendors/VendorRegister";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function VendorsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, navigate, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "reviewer") && access.workspaceId !== "demo";
  const hasVendorRecord = parseVendorRoute(search).vendorId !== null;
  useOwnPageHeader(admitted && !verifyingNavigation && hasVendorRecord);
  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  return (
    <VendorRegister
      key={sessionKey}
      access={access}
      search={search}
      verifyingNavigation={verifyingNavigation}
      onNavigate={navigate}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
