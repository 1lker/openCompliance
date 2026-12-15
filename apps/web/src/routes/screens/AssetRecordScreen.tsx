import { useParams } from "@tanstack/react-router";
import AssetRecordPage from "../../assets/AssetRecordPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function AssetRecordScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const params = useParams({ strict: false });
  const assetId = typeof params.assetId === "string" ? params.assetId : "";
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="assets" />
  ) : (
    <AssetRecordPage
      key={`${sessionKey}:${assetId}`}
      access={access}
      assetId={assetId}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
