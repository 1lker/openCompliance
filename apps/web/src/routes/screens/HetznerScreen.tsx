import { isRoleRestricted } from "../../workspace-session/selectors";
import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { hetznerScreen } from "../../connector-screen/hetzner";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function HetznerScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access || isRoleRestricted(access, "hetzner")) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="hetzner" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={hetznerScreen} />
  );
}
