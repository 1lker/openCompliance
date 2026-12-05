import OktaConnection from "../../okta-connection/OktaConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function OktaScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  const { onOktaHeaderAction } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="okta" />
  ) : (
    <OktaConnection key={sessionKey} access={access} onHeaderAction={onOktaHeaderAction} />
  );
}
