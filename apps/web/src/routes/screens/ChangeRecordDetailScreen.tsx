import ChangeRecordPage from "../../change-records/ChangeRecordPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ChangeRecordDetailScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const admitted = (access?.role === "operator" || access?.role === "participant" || access?.role === "reviewer")
    && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);
  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  if (verifyingNavigation) {
    return <WorkspacePending view="changes" />;
  }
  const changeId = new URLSearchParams(search).get("changeId") ?? "";
  return (
    <ChangeRecordPage
      key={`${sessionKey}:${changeId}`}
      access={access}
      changeId={changeId}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
