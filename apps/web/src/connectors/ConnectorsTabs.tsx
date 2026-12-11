import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav } from "../ui/layout";
import { isRoleRestricted } from "../workspace-session/selectors";

export type ConnectorTabView = "connectors" | "connector-coverage" | "prowler-scans";

export const CONNECTOR_TABS: readonly { view: ConnectorTabView; label: string }[] = [
  { view: "connectors", label: "Connectors" },
  { view: "connector-coverage", label: "Connector coverage" },
  { view: "prowler-scans", label: "Prowler scans" },
];

export function allowedConnectorTabs(access: WorkspaceAccess | undefined): readonly { view: ConnectorTabView; label: string }[] {
  if (!access) return [];
  return CONNECTOR_TABS.filter((tab) => !isRoleRestricted(access, tab.view));
}

/**
 * Area navigation shared across Connectors, Connector coverage, and Prowler scans list views.
 * Filters out sections restricted for the signed-in role and omits the bar when <= 1 section is allowed.
 */
export function ConnectorsTabs({
  current,
  hasDivider = false,
}: {
  current: ConnectorTabView;
  hasDivider?: boolean;
}) {
  const { access } = useWorkspaceRoute();
  const tabs = allowedConnectorTabs(access);

  return (
    <AreaNav
      label="Connectors sections"
      currentId={current}
      hasDivider={hasDivider}
      items={tabs.map((tab) => ({
        id: tab.view,
        label: tab.label,
        href: workspaceHref(tab.view),
      }))}
    />
  );
}
