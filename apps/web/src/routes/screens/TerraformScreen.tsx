import { isRoleRestricted } from "../../workspace-session/selectors";
import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { terraformScreen } from "../../connector-screen/terraform";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function TerraformScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access || isRoleRestricted(access, "terraform")) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="terraform" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={terraformScreen} />
  );
}
