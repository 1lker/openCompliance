import { useCallback, useEffect, useState } from "react";
import SlackConnection from "../../slack-connection/SlackConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

/** The search parameter in which the server names why an install that came back from Slack did not connect. */
const INSTALL_ERROR = "slackError";

export default function SlackScreen() {
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch } = useWorkspaceRoute();
  const { onSlackHeaderAction } = useShellActions();
  const returned = new URLSearchParams(search).get(INSTALL_ERROR);
  // The reason is held here and the URL cleaned first: the connection screen remounts while the
  // cleaned URL is verified, and a toast shown before that would close with it.
  const [installError, setInstallError] = useState<string | null>(null);
  useEffect(() => {
    if (!returned) return;
    setInstallError(returned);
    const next = new URLSearchParams(search);
    next.delete(INSTALL_ERROR);
    next.set("view", "slack");
    onNavigateSearch(`?${next.toString()}`, { replace: true });
  }, [returned, search, onNavigateSearch]);
  const onInstallErrorShown = useCallback(() => setInstallError(null), []);
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="slack" />
  ) : (
    <SlackConnection key={sessionKey} access={access} onHeaderAction={onSlackHeaderAction}
      installError={returned ? null : installError} onInstallErrorShown={onInstallErrorShown} />
  );
}
