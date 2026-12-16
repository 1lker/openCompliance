import { useCallback } from "react";
import { SETUP_PARAM } from "../../home/FirstRunGuide";
import OperatorHome from "../../home/OperatorHome";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function OverviewScreen() {
  const { access, sessionKey, overview, onAccessChange, onNavigateSearch } = useWorkspaceRoute();
  const openSetup = useCallback(() => onNavigateSearch(`?${SETUP_PARAM}=1`, { replace: true }), [onNavigateSearch]);
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return (
    <OperatorHome
      key={`operator-home:${sessionKey}`}
      access={access}
      sessionKey={sessionKey}
      overview={overview}
      onAccessChange={onAccessChange}
      onOpenSetup={openSetup}
    />
  );
}
