import { useState } from "react";
import FrameworkPacks from "../../framework-packs/FrameworkPacks";
import StarterControlsDrawer from "../../starter-controls/StarterControlsDrawer";
import { useStarterFlow } from "../../starter-controls/useStarterFlow";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function FrameworksScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { starterRequest } = useShellActions();
  const isOperator = access?.role === "operator";
  const starter = useStarterFlow({ isEnabled: isOperator, search, isVerifying: verifyingNavigation, request: starterRequest, onNavigateSearch });
  /** Counts the times the flow added controls, so the frameworks and their requirement view load the new counts instead of showing what they had. */
  const [additions, setAdditions] = useState(0);
  if (!isOperator) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="frameworks" />
  ) : (
    <>
      <FrameworkPacks key={`${sessionKey}:${additions}`} access={access} search={search} onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange} onAddStarter={starter.open} />
      <StarterControlsDrawer key={sessionKey} access={access} search={search} openOn={starter.openOn}
        onClose={({ created }) => { starter.close(); if (created) setAdditions((count) => count + 1); }}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    </>
  );
}
