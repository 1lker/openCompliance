import { isAuditsView, type AuditsView } from "../audits/sections";
import { isConnectorAreaView, type ConnectorAreaView } from "../connectors/sections";
import { isSettingsView, type SettingsSectionView } from "../settings/sections";
import type { WorkspaceView } from "../workspace-session/types";

export type InnerSidebarAreaId = "settings" | "audits" | "connectors";

export type InnerSidebarShellMatch =
  | { readonly area: "settings"; readonly view: SettingsSectionView }
  | { readonly area: "audits"; readonly view: AuditsView }
  | { readonly area: "connectors"; readonly view: ConnectorAreaView };

/**
 * Single source mapping a workspace view to the area shell that hosts it: Settings (its section list), Audits and
 * Connectors (their title and tabs). Used by `WorkspaceRouteOutlet` to mount the shell around the view.
 */
export function matchInnerSidebarShell(view: WorkspaceView | undefined): InnerSidebarShellMatch | undefined {
  if (!view) return undefined;
  if (isSettingsView(view)) return { area: "settings", view };
  if (isAuditsView(view)) return { area: "audits", view };
  if (isConnectorAreaView(view)) return { area: "connectors", view };
  return undefined;
}
