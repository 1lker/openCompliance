import EvidenceRetentionPage from "../../evidence-retention/EvidenceRetentionPage";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function EvidenceRetentionScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } =
    useWorkspaceRoute();
  const admitted = access?.role === "operator" && access.workspaceId !== "demo";
  useOwnPageHeader(admitted && !verifyingNavigation);

  if (!admitted) {
    return <OverviewFallback overview={overview} />;
  }
  if (verifyingNavigation) {
    return <WorkspacePending view="evidence-retention" />;
  }
  return (
    <EvidenceRetentionPage
      key={sessionKey}
      access={access}
      search={search}
      onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange}
    />
  );
}
