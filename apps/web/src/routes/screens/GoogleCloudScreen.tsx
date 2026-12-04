import GoogleCloudConnection from "../../google-cloud/GoogleCloudConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function GoogleCloudScreen() {
  const { access, sessionKey, verifyingNavigation, overview, onAccessChange } = useWorkspaceRoute();
  const { onGoogleCloudHeaderAction } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="google-cloud" />
  ) : (
    <GoogleCloudConnection
      key={sessionKey}
      access={access}
      onAccessChange={onAccessChange}
      onHeaderAction={onGoogleCloudHeaderAction}
    />
  );
}
