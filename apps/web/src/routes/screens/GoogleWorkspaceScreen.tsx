import GoogleWorkspaceConnector from "../../google-workspace/GoogleWorkspaceConnector";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function GoogleWorkspaceScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { onGoogleHeaderAction } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="google-workspace" />
  ) : (
    <GoogleWorkspaceConnector
      key={sessionKey}
      access={access}
      onAccessChange={onAccessChange}
      onHeaderAction={onGoogleHeaderAction}
    />
  );
}
