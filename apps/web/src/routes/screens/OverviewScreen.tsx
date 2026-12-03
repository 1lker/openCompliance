import OperatorOverviewWorkflow from "../../overview-workflow/OperatorOverviewWorkflow";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function OverviewScreen() {
  const { access, sessionKey, overview, onAccessChange } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return (
    <OperatorOverviewWorkflow
      key={`operator-overview:${sessionKey}`}
      access={access}
      sessionKey={sessionKey}
      overview={overview}
      onAccessChange={onAccessChange}
    />
  );
}
