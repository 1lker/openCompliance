import { isRoleRestricted } from "../../workspace-session/selectors";
import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { clerkScreen } from "../../connector-screen/clerk";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function ClerkScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access || isRoleRestricted(access, "clerk")) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="clerk" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={clerkScreen} />
  );
}
