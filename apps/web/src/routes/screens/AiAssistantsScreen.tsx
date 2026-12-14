import AiAssistantsView from "../../ai-assistants/AiAssistantsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";

export default function AiAssistantsScreen() {
  const { access, sessionKey, search, verifyingNavigation, onNavigateSearch } = useWorkspaceRoute();
  return !access || verifyingNavigation
    ? <WorkspacePending view="ai-assistants" />
    : <AiAssistantsView key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch} />;
}
