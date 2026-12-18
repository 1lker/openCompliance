import ConnectorScreen from "../../connector-screen/ConnectorScreen";
import { auth0Screen } from "../../connector-screen/auth0";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function Auth0Screen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="auth0" />
  ) : (
    <ConnectorScreen key={sessionKey} access={access} definition={auth0Screen} />
  );
}
