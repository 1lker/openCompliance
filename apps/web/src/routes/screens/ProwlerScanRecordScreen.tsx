import { useParams } from "@tanstack/react-router";
import { ProwlerScanRecordPage } from "../../prowler-scans/ProwlerScanRecordPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ProwlerScanRecordScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const params = useParams({ strict: false });
  const scanId = typeof params.scanId === "string" ? params.scanId : "";
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="prowler-scans" />
  ) : (
    <ProwlerScanRecordPage
      key={`${sessionKey}:${scanId}`}
      access={access}
      scanId={scanId}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
