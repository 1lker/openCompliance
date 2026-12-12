import type { WorkspaceAccess } from "../api";
import { auditsRouteShowsInnerSidebar, isAuditsView, type AuditsView } from "../audits/sections";
import { connectorsRouteShowsInnerSidebar, isConnectorAreaView, type ConnectorAreaView } from "../connectors/sections";
import { isSettingsView, settingsRouteShowsInnerSidebar, type SettingsSectionView } from "../settings/sections";
import type { WorkspaceView } from "../workspace-session/types";

export type InnerSidebarAreaId = "settings" | "audits" | "connectors";

export type InnerSidebarShellMatch =
  | { readonly area: "settings"; readonly view: SettingsSectionView }
  | { readonly area: "audits"; readonly view: AuditsView }
  | { readonly area: "connectors"; readonly view: ConnectorAreaView };

/**
 * Every `<InnerNavLayout>` host in `apps/web/src/`:
 * - `"route"` hosts are predicted on render 1 by `predictsInnerSidebar` and mounted via `matchInnerSidebarShell`;
 * - `"data"` hosts depend on server data and report via `InnerNavLayout` once loaded.
 */
export const INNER_SIDEBAR_HOSTS = {
  "src/settings/SettingsShell.tsx": { kind: "route", area: "settings" },
  "src/audits/AuditsShell.tsx": { kind: "route", area: "audits" },
  "src/audit-engagements/EngagementDetailSheet.tsx": { kind: "route", area: "audits" },
  "src/connectors/ConnectorsShell.tsx": { kind: "route", area: "connectors" },
  "src/framework-packs/FrameworkPageShell.tsx": {
    kind: "data",
    reason: "active ISO/IEC 27001 sidebar depends on /api/framework-packs activation state",
  },
} as const satisfies Record<
  string,
  | { readonly kind: "route"; readonly area: InnerSidebarAreaId }
  | { readonly kind: "data"; readonly reason: string }
>;

/**
 * Single source mapping a workspace view to the area shell that renders its `<InnerNavLayout>`.
 * Shared by `WorkspaceRouteOutlet` (mounting the shell) and `predictsInnerSidebar` (render-1 prediction).
 */
export function matchInnerSidebarShell(view: WorkspaceView | undefined): InnerSidebarShellMatch | undefined {
  if (!view) return undefined;
  if (isSettingsView(view)) return { area: "settings", view };
  if (isAuditsView(view)) return { area: "audits", view };
  if (isConnectorAreaView(view)) return { area: "connectors", view };
  return undefined;
}

/**
 * Predicts whether a desktop view mounts an inner sidebar before its screen renders and reports
 * via `useReportInnerSidebar`. Held only until the active screen reports.
 */
export function predictsInnerSidebar(
  view: WorkspaceView | undefined,
  search: string,
  locationHref: string,
  access: WorkspaceAccess | undefined,
): boolean {
  if (!access || !view) return false;
  if (view === "settings") return settingsRouteShowsInnerSidebar(view, access);
  if (view === "audits") return auditsRouteShowsInnerSidebar(view, search, access);
  const match = matchInnerSidebarShell(view);
  if (!match) return false;
  switch (match.area) {
    case "settings":
      return settingsRouteShowsInnerSidebar(match.view, access);
    case "audits":
      return auditsRouteShowsInnerSidebar(match.view, search, access);
    case "connectors":
      return connectorsRouteShowsInnerSidebar(match.view, locationHref, access);
  }
}
