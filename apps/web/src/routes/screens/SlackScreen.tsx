import SlackConnection from "../../slack-connection/SlackConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useReturnedReason } from "../useReturnedReason";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

/** The search parameter in which the server names why an install that came back from Slack did not connect. */
const INSTALL_ERROR = "slackError";

export default function SlackScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  const { onSlackHeaderAction } = useShellActions();
  const { reason: installError, shown: onInstallErrorShown } = useReturnedReason(INSTALL_ERROR, "slack");
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="slack" />
  ) : (
    <SlackConnection key={sessionKey} access={access} onHeaderAction={onSlackHeaderAction}
      installError={installError} onInstallErrorShown={onInstallErrorShown} />
  );
}
