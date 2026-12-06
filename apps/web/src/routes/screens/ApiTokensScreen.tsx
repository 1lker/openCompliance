import ApiTokensView from "../../api-tokens/ApiTokensView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ApiTokensScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { apiTokenCreateRequest, onApiTokenCreateReady } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="api-tokens" />
    : <ApiTokensView key={sessionKey} access={access} createRequest={apiTokenCreateRequest}
      onCreateReady={onApiTokenCreateReady} onAccessChange={onAccessChange} />;
}
