import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { isRoleRestricted } from "../workspace-session/selectors";
import { connectorSettingsQueryOptions } from "./connectorSettings";
import type { ConnectorProvider } from "./transport";
import { connectorText } from "./connectorText";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { serverHealthHref, testSelectionHref } from "../settings/links";

/** Shared navigation links shown in every connection page's header overflow menu. */
export const connectionHeaderLinks: MoreMenuProps["items"] = [
  { get label() { return connectorText("connectors.openWorkspaceSettings"); }, href: serverHealthHref },
  { get label() { return connectorText("connectors.whichTestsCount"); }, href: testSelectionHref },
];

const verifiedProviders = new Set<ConnectorProvider>([
  "anthropic", "openai", "onepassword", "kandji", "personio", "tailscale", "sentinelone", "fleet",
  "okta", "jamf_pro", "crowdstrike_falcon", "sophos_central", "snowflake", "jira", "linear", "bamboohr",
  "azure", "entra", "google_cloud", "intune", "microsoft_defender_endpoint", "clerk", "doppler",
  "aws", "oci", "kubernetes", "snyk", "posthog",
  "digitalocean", "hetzner", "jumpcloud", "render", "mongodb_atlas", "azure_devops", "bitbucket", "gitlab",
  "cloudflare", "vercel", "supabase", "netlify", "auth0", "sentry", "zendesk", "confluence",
]);

/**
 * Providers whose account fields (a Confluence site, an organization ID) the server lets a connected connector change
 * while keeping the saved secret: the secret can only reach the provider's own host. Mirrors `RETARGETABLE` in
 * `apps/api/crates/views/src/connector_settings_routes/live_credentials.rs`.
 * Hetzner's saved projects are edited through a path of their own there (`hetzner::edits_projects`).
 */
export const retargetableProviders: ReadonlySet<ConnectorProvider> = new Set<ConnectorProvider>([
  "anthropic", "clerk", "confluence", "hetzner", "openai", "zendesk",
]);

const identityProviders = new Set<ConnectorProvider>([
  "datadog", "tenable_vm", "qualys_vmdr", "deel", "rippling", "notion", "knowbe4", "pagerduty",
]);

/** Only providers that verify and replace the active token in the settings transaction. */
export function useCredentialChange(access: WorkspaceAccess, provider: ConnectorProvider, connected: boolean, needsIdentity = identityProviders.has(provider)) {
  const [open, setOpen] = useState(false);
  const { settled, isExampleWorkspace } = useExampleIdentity(access);
  const enabled = (verifiedProviders.has(provider) || identityProviders.has(provider)) && connected && settled && !isExampleWorkspace && !isRoleRestricted(access, "setup-check");
  const settings = useQuery({ ...connectorSettingsQueryOptions(access, provider), enabled, refetchInterval: needsIdentity ? 30_000 : false });
  const canChange = enabled && settings.isSuccess && (!needsIdentity || (settings.data.verifiedAccount
    && settings.data.fields.every((field) => !field.secret || field.source !== "environment")))
    && settings.data.canSaveSecrets && !settings.data.turnedOff
    && settings.data.fields.some((field) => field.secret && field.key !== "OPEN_COMPLIANCE_KUBERNETES_CA_FILE" && field.source === "app");
  const items: MoreMenuProps["items"] = canChange ? [
    {
      label: connectorText(retargetableProviders.has(provider) ? "connectors.editConnection" : "connectors.changeCredentials"),
      onClick: () => setOpen(true),
    },
    ...connectionHeaderLinks,
  ] : connectionHeaderLinks;
  return { items, isOpen: canChange && open, close: () => setOpen(false) };
}
