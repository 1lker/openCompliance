import NotificationsView from "../../notifications/NotificationsView";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

export default function NotificationsScreen() {
  const { access, verifyingNavigation, overview } = useWorkspaceRoute();
  const { notifications } = useShellActions();
  if (access?.role !== "operator") return <OverviewFallback overview={overview} />;
  return verifyingNavigation
    ? <WorkspacePending view="notifications" />
    : <NotificationsView controller={notifications} />;
}
