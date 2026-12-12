import type { WorkspaceAccess } from "../api";
import { auditsRouteShowsInnerSidebar, isAuditsView } from "../audits/AuditsShell";
import { connectorsRouteShowsInnerSidebar, isConnectorAreaView } from "../connectors/ConnectorsShell";
import { isSettingsView, visibleSettingsSections } from "../settings/sections";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";

/**
 * Route list predicting which desktop views mount an inner sidebar before their screen renders
 * and reports via `useReportInnerSidebar`. Held only until the active screen reports.
 */
export function predictsInnerSidebar(
  view: WorkspaceView | undefined,
  search: string,
  locationHref: string,
  access: WorkspaceAccess | undefined,
): boolean {
  if (!access || !view) return false;
  if (view === "settings" || (isSettingsView(view) && !isRoleRestricted(access, view))) {
    return visibleSettingsSections(access).length > 1;
  }
  if (view === "audits" || isAuditsView(view)) {
    return auditsRouteShowsInnerSidebar(view, search, access);
  }
  if (isConnectorAreaView(view)) {
    return connectorsRouteShowsInnerSidebar(view, locationHref, access);
  }
  return false;
}
