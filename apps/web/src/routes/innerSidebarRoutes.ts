import { isAuditsView, type AuditsView } from "../audits/sections";
import { isConnectorAreaView, type ConnectorAreaView } from "../connectors/sections";
import type { WorkspaceView } from "../workspace-session/types";

export type InnerSidebarShellMatch =
  | { readonly area: "audits"; readonly view: AuditsView }
  | { readonly area: "connectors"; readonly view: ConnectorAreaView };

/**
 * Single source mapping a workspace view to the area shell that hosts it: Audits and Connectors (their title and
 * tabs). Used by `WorkspaceRouteOutlet` to mount the shell around the view.
 */
export function matchInnerSidebarShell(view: WorkspaceView | undefined): InnerSidebarShellMatch | undefined {
  if (!view) return undefined;
  if (isAuditsView(view)) return { area: "audits", view };
  if (isConnectorAreaView(view)) return { area: "connectors", view };
  return undefined;
}
