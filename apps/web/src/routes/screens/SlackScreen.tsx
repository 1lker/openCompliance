import { useCallback } from "react";
import SlackConnection from "../../slack-connection/SlackConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

/** The search parameter in which the server names why an install that came back from Slack did not connect. */
const INSTALL_ERROR = "slackError";

export default function SlackScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch } = useWorkspaceRoute();
  const { onSlackHeaderAction } = useShellActions();
  const installError = new URLSearchParams(search).get(INSTALL_ERROR);
  const onInstallErrorShown = useCallback(() => {
    const next = new URLSearchParams(search);
    next.delete(INSTALL_ERROR);
    next.set("view", "slack");
    onNavigateSearch(`?${next.toString()}`, { replace: true });
  }, [search, onNavigateSearch]);
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="slack" />
  ) : (
    <SlackConnection key={sessionKey} access={access} onHeaderAction={onSlackHeaderAction}
      installError={installError} onInstallErrorShown={onInstallErrorShown} />
  );
}
