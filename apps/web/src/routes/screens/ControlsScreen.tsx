import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import ControlRegister from "../../controls/ControlRegister";
import { invalidateControlData } from "../../controls/useControlRegister";
import FocusedControl, { parseControlsRoute } from "../../controls/FocusedControl";
import FocusedEvidenceRequest from "../../controls/FocusedEvidenceRequest";
import { controlRecordSearch } from "../../controls/links";
import StarterControlsDrawer from "../../starter-controls/StarterControlsDrawer";
import { useStarterFlow } from "../../starter-controls/useStarterFlow";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { ADOPT_STARTER_CONTROLS_REQUIRES, meets } from "../../workspace-session/capabilities";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ControlsScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { controlCreateRequested, onControlCreateHandled } = useShellActions();
  const queryClient = useQueryClient();
  const isOperator = access?.role === "operator";
  const canAdoptStarter = Boolean(access && meets(access, ADOPT_STARTER_CONTROLS_REQUIRES));
  const route = parseControlsRoute(search);
  const legacyControlTarget = route.kind === "control" && route.focus && !route.focus.canonicalPath ? route.focus : null;
  const starter = useStarterFlow({ isEnabled: canAdoptStarter && route.kind === "catalogue", search, isVerifying: verifyingNavigation, onNavigateSearch });
  const { close: closeStarter } = starter;
  const prevSessionKey = useRef(sessionKey);
  useEffect(() => {
    if (prevSessionKey.current === sessionKey) return;
    prevSessionKey.current = sessionKey;
    closeStarter();
  }, [sessionKey, closeStarter]);
  useEffect(() => {
    if (!isOperator || verifyingNavigation || !legacyControlTarget) return;
    onNavigateSearch(
      controlRecordSearch(legacyControlTarget.controlId, {
        tab: legacyControlTarget.hasExplicitTab ? legacyControlTarget.tab : undefined,
        revision: legacyControlTarget.expectedRevision,
        from: legacyControlTarget.from,
      }),
      { replace: true, settled: true },
    );
  }, [isOperator, verifyingNavigation, legacyControlTarget, onNavigateSearch]);
  /** Counts the times the flow added controls, so the register loads them instead of showing what it had. */
  const [additions, setAdditions] = useState(0);
  if (!isOperator) return <OverviewFallback overview={overview} />;
  if (route.kind === "catalogue") {
    return (
      <>
        <ControlRegister
          key={`${sessionKey}:${additions}`}
          access={access}
          search={search}
          verifyingNavigation={verifyingNavigation}
          createRequested={controlCreateRequested}
          onCreateRequestHandled={onControlCreateHandled}
          onAddStarter={starter.open}
          onNavigateSearch={onNavigateSearch}
          onAccessChange={onAccessChange}
        />
        <OverlayPresence key={sessionKey} value={canAdoptStarter ? (starter.openOn ?? null) : null}>
          {(openOn) => (
            <StarterControlsDrawer access={access} search={search} openOn={openOn}
              onClose={({ created }) => {
                starter.close();
                if (created) {
                  invalidateControlData(queryClient, access);
                  setAdditions((count) => count + 1);
                }
              }}
              onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
          )}
        </OverlayPresence>
      </>
    );
  }
  if (verifyingNavigation) return <WorkspacePending view="controls" />;
  if (route.kind === "evidence-request") {
    return <FocusedEvidenceRequest key={`${sessionKey}:${search}`} access={access} focus={route.focus} onAccessChange={onAccessChange} />;
  }
  if (legacyControlTarget) return null;
  // The control page stays when only its link's revision changes, as when it follows a revision saved on it.
  const page = route.focus ? `control:${route.focus.controlId}` : search;
  return (
    <FocusedControl key={`${sessionKey}:${page}`} access={access} focus={route.focus} onNavigateSearch={onNavigateSearch}
      onAccessChange={onAccessChange} />
  );
}
