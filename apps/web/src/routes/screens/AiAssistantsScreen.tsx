import AiAssistantsView from "../../ai-assistants/AiAssistantsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";

export default function AiAssistantsScreen() {
  const { access, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  return !access || verifyingNavigation
    ? <WorkspacePending view="ai-assistants" />
    : <AiAssistantsView key={sessionKey} access={access} />;
}
