import ControlRegister from "../../controls/ControlRegister";
import FocusedControl, { parseControlsRoute } from "../../controls/FocusedControl";
import FocusedEvidenceRequest from "../../controls/FocusedEvidenceRequest";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ControlsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { controlCreateRequest } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  if (verifyingNavigation) return <WorkspacePending view="controls" />;
  const route = parseControlsRoute(search);
  if (route.kind === "catalogue") {
    return (
      <ControlRegister
        key={sessionKey}
        access={access}
        search={search}
        createRequest={controlCreateRequest}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  }
  if (route.kind === "evidence-request") {
    return <FocusedEvidenceRequest key={`${sessionKey}:${search}`} access={access} focus={route.focus} onAccessChange={onAccessChange} />;
  }
  return <FocusedControl key={`${sessionKey}:${search}`} access={access} focus={route.focus} onAccessChange={onAccessChange} />;
}
