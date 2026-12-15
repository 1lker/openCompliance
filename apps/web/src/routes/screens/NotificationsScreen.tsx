import NotificationsView, { MemberNotificationsView } from "../../notifications/NotificationsView";
import { reachesSection } from "../../workspace-session/capabilities";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";

export default function NotificationsScreen() {
  const { access, verifyingNavigation } = useWorkspaceRoute();
  const { notifications } = useShellActions();
  if (!access || verifyingNavigation) return <WorkspacePending view="notifications" />;
  return access.role === "operator" && reachesSection(access, "notificationChannels")
    ? <NotificationsView controller={notifications} />
    : <MemberNotificationsView access={access} />;
}
