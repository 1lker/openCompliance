import ApiTokensView from "../../api-tokens/ApiTokensView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ApiTokensScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { apiTokenCreateRequest, onApiTokenCreateReady } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="api-tokens" />
    : <ApiTokensView key={sessionKey} access={access} createRequest={apiTokenCreateRequest} search={search}
      onCreateReady={onApiTokenCreateReady} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />;
}
