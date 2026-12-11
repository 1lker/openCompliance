import { Tab, TabList } from "@astryxdesign/core/TabList";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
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
 * Area tabs shared across Connectors, Connector coverage, and Prowler scans list views.
 * Filters out tabs restricted for the signed-in role and omits the tab bar when <= 1 tab is allowed.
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
  if (tabs.length <= 1) return null;

  return (
    <TabList value={current} onChange={() => undefined} hasDivider={hasDivider} aria-label="Connectors sections">
      {tabs.map((tab) => (
        <Tab key={tab.view} value={tab.view} label={tab.label} href={workspaceHref(tab.view)} />
      ))}
    </TabList>
  );
}
