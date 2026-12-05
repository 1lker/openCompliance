import { CONNECTOR_RETURNS } from "../../connector-return/connectorReturn";
import { useReturnedReason } from "../../connector-return/useReturnedReason";
import SlackConnection from "../../slack-connection/SlackConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SlackScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  const { onSlackHeaderAction } = useShellActions();
  const { reason: installError, shown: onInstallErrorShown } = useReturnedReason(CONNECTOR_RETURNS.slack.param, "slack");
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="slack" />
  ) : (
    <SlackConnection key={sessionKey} access={access} onHeaderAction={onSlackHeaderAction}
      installError={installError} onInstallErrorShown={onInstallErrorShown} />
  );
}
