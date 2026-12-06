import RipplingConnection from "../../rippling-connection/RipplingConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function RipplingScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  const { onRipplingHeaderAction } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="rippling" />
  ) : (
    <RipplingConnection key={sessionKey} access={access} onHeaderAction={onRipplingHeaderAction} />
  );
}
