import { isRoleRestricted } from "../../workspace-session/selectors";
import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { dopplerScreen } from "../../connector-screen/doppler";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function DopplerScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (!access || isRoleRestricted(access, "doppler")) return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="doppler" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={dopplerScreen} />
  );
}
