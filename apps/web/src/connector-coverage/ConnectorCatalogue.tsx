import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { ToggleButton } from "@astryxdesign/core/ToggleButton";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorRowHealth } from "../connectors/connectionState";
import {
  canOpenProviderSetup, CONNECTOR_CATEGORY_LABELS, CONNECTOR_CATEGORY_ORDER, providerDisplay, type ConnectorCategory,
} from "../connectors/providerDisplay";
import { isScreenless, type ScreenlessConnectorProvider } from "../connectors/sections";
import { reconnectsOnOwnScreen, type Connector, type ConnectorProvider } from "../connectors/transport";
import type { ConnectorRow } from "../connectors/useConnectorRows";
import { CatalogueCard, InlineRow, Region, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";

// The inventory names the selected scope (often just "Account"). Describe the evidence within it.
const collections: Partial<Record<ConnectorProvider, string>> = {
  github: "Repository settings and pull request reviews",
  google_workspace: "Administrator verification and directory settings",
  google_cloud: "Project configuration and access policies",
  slack: "Workspace members and their account status",
  email_domain: "Public DNS records for email authentication",
  azure: "Security settings across subscriptions",
  aws: "Account security settings and storage permissions",
  entra: "Administrator authentication and role assignments",
  okta: "Multi-factor authentication for administrators",
  rippling: "Employee roster and managed devices",
  jumpcloud: "User authentication and disk encryption",
  supabase: "Organization access and project settings",
  vercel: "Team members, owners and project settings",
  cloudflare: "Account access, two-factor authentication and zones",
  netlify: "Team access, audit logs and site security",
  heroku: "Account access and application settings",
  render: "Workspace members and service settings",
  digitalocean: "Team access and cloud infrastructure settings",
  mongodb_atlas: "Organization access and database security settings",
  intune: "Managed devices and compliance policies",
  jamf_pro: "Managed Mac inventory and disk encryption",
  kandji: "Device inventory and FileVault status",
  azure_devops: "Repository permissions and branch policies",
  bitbucket: "Repository settings and merge checks",
  gitlab: "Project settings and merge request approvals",
  crowdstrike_falcon: "Endpoint inventory and sensor health",
  microsoft_defender_endpoint: "Endpoint inventory and protection status",
  datadog: "Log retention, archives and detection rules",
  knowbe4: "Security training enrolments and completion",
  onepassword: "User accounts and sign-in events",
  pagerduty: "Services and incident response settings",
  bamboohr: "Employee directory, hire dates and departures",
  deel: "People directory, start dates and departures",
  jira: "Project issues and service requests",
  snyk: "Repository scans and open security issues",
  sophos_central: "Endpoint protection status",
  snowflake: "Account access, user roles and sign-in history",
};

type Props = {
  access: WorkspaceAccess;
  rows: ConnectorRow[];
  onConnect: (provider: ScreenlessConnectorProvider) => void;
  onReconnect: (connector: Connector) => void;
};

function connectAction(row: ConnectorRow, { onConnect, onReconnect }: Props) {
  const { provider } = row;
  const { label, setup } = providerDisplay[provider];
  if (row.kind === "inventory" && row.connector.collection === "disconnected" && !reconnectsOnOwnScreen(provider)) {
    return <Button variant="secondary" label="Reconnect" aria-label={`Reconnect ${label}`} onClick={() => onReconnect(row.connector)} />;
  }
  if (isScreenless(provider)) {
    return <Button variant="secondary" label="Connect" aria-label={`Connect ${label}`} onClick={() => onConnect(provider)} />;
  }
  if (!setup.href) return null;
  return <Button variant="secondary" label="Connect" aria-label={`Connect ${label}`} href={setup.href} />;
}

export function ConnectorCatalogue(props: Props) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<ConnectorCategory>();
  const needle = query.trim().toLowerCase();
  const matches = props.rows.filter((row) => {
    if (connectorRowHealth(row) !== "not_configured") return false;
    const { provider } = row;
    if (!isScreenless(provider) && !canOpenProviderSetup(props.access, provider)) return false;
    const display = providerDisplay[provider];
    if (category && display.category !== category) return false;
    return !needle || [
      display.label, display.resources, CONNECTOR_CATEGORY_LABELS[display.category], collections[provider],
      provider.replaceAll("_", " "),
    ].some((value) => value?.toLowerCase().includes(needle));
  }).sort((a, b) => providerDisplay[a.provider].label.localeCompare(providerDisplay[b.provider].label, "en"));

  return (
    <Region title="Available connectors" actions={(
      <TextInput label="Search connectors" isLabelHidden placeholder="Search connectors" startIcon="search"
        hasClear value={query} onChange={setQuery} />
    )}>
      <InlineRow role="group" aria-label="Connector categories">
        {CONNECTOR_CATEGORY_ORDER.map((key) => (
          <ToggleButton key={key} label={CONNECTOR_CATEGORY_LABELS[key]} isPressed={category === key}
            onPressedChange={(pressed) => setCategory(pressed ? key : undefined)} />
        ))}
      </InlineRow>
      {matches.length ? (
        <TileGrid maxColumns={2} aria-label="Available connectors">
          {matches.map((row) => {
            const { provider } = row;
            const display = providerDisplay[provider];
            return (
              <CatalogueCard
                key={provider}
                mark={<Mark kind="connector" id={provider} size="lg">{null}</Mark>}
                name={display.label}
                meta={CONNECTOR_CATEGORY_LABELS[display.category]}
                description={collections[provider] ?? display.resources}
                action={connectAction(row, props)}
              />
            );
          })}
        </TileGrid>
      ) : needle || category ? (
        <EmptyState title="No connectors match" headingLevel={3} isCompact
          description="Change or clear the filters to see more connectors."
          actions={<Button label="Clear filters" variant="secondary" onClick={() => {
            setQuery("");
            setCategory(undefined);
          }} />} />
      ) : (
        <Text color="secondary">No connectors are available to add.</Text>
      )}
    </Region>
  );
}
