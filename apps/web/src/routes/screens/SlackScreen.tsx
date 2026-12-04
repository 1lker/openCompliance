import SlackConnection from "../../slack-connection/SlackConnection";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function SlackScreen() {
  const { access, sessionKey, verifyingNavigation, overview } = useWorkspaceRoute();
  const { onSlackHeaderAction } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation ? (
    <WorkspacePending view="slack" />
  ) : (
    <SlackConnection key={sessionKey} access={access} onHeaderAction={onSlackHeaderAction} />
  );
}
