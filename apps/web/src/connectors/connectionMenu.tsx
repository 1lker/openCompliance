import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { isRoleRestricted } from "../workspace-session/selectors";
import { connectorSettingsQueryOptions } from "./connectorSettings";
import type { ConnectorProvider } from "./transport";
import { connectorText } from "./connectorText";
import { ConnectorConnect } from "./ConnectorConnect";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { serverHealthHref, testSelectionHref } from "../settings/links";

/** Shared navigation links shown in every connection page's header overflow menu. */
export const connectionHeaderLinks: MoreMenuProps["items"] = [
  { get label() { return connectorText("connectors.openWorkspaceSettings"); }, href: serverHealthHref },
  { get label() { return connectorText("connectors.whichTestsCount"); }, href: testSelectionHref },
];

/**
 * Providers that read their account through a connection made in a step of its own, after the credentials are saved. A
 * connected one keeps its account and takes a new credential for it; before that step, every saved value can be changed.
 */
const connectedInAStep: ReadonlySet<ConnectorProvider> = new Set<ConnectorProvider>([
  "azure_devops", "bitbucket", "digitalocean", "gitlab", "google_workspace", "jumpcloud", "mongodb_atlas", "render", "slack",
]);

/** Providers whose connection is made again by its own sign-in or install once their app's credentials changed. */
const connectedBySignIn: ReadonlySet<ConnectorProvider> = new Set<ConnectorProvider>(["google_workspace", "slack"]);

/**
 * How a saved connection is changed: `connection` edits everything the connect form has, `credentials` gives a
 * connected account a new credential, and `setup` changes what was saved before the account is connected.
 */
export type ConnectionEdit = "connection" | "credentials" | "setup";

function editOf(provider: ConnectorProvider, connected: boolean): ConnectionEdit | null {
  if (!connectedInAStep.has(provider)) return connected ? "connection" : null;
  return connected && !connectedBySignIn.has(provider) ? "credentials" : "setup";
}

/**
 * The header menu's item that changes what an administrator saved for a connector, with its form. `connected` says
 * whether the connector reads its account now. `onSaved` runs once the server uses the new values, with the settings
 * that changed.
 */
export function useCredentialChange(access: WorkspaceAccess, provider: ConnectorProvider, connected: boolean,
  onSaved?: (keys: readonly string[]) => void) {
  const [open, setOpen] = useState(false);
  const { settled, isExampleWorkspace } = useExampleIdentity(access);
  const mode = editOf(provider, connected);
  const enabled = mode !== null && settled && !isExampleWorkspace && !isRoleRestricted(access, "setup-check");
  const settings = useQuery({ ...connectorSettingsQueryOptions(access, provider), enabled });
  const canChange = enabled && settings.isSuccess && !settings.data.turnedOff
    && settings.data.fields.some((field) => field.source === "app" && (mode !== "credentials" || field.secret));
  const items: MoreMenuProps["items"] = canChange ? [
    {
      label: connectorText(mode === "connection" ? "connectors.editConnection" : "connectors.changeCredentials"),
      onClick: () => setOpen(true),
    },
    ...connectionHeaderLinks,
  ] : connectionHeaderLinks;
  const dialog = canChange && open && (
    <ConnectorConnect provider={provider} access={access} edit={mode} onEditClose={() => setOpen(false)} onEditSaved={onSaved} />
  );
  return { items, dialog };
}
