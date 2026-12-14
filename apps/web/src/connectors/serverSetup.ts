import type { ConnectorProvider } from "./transport";

/**
 * Connectors that keep a token the server encrypts at rest (an OAuth grant or a stored API token), so the server also
 * needs its encryption secret, which `compose.encryption-secret.yaml` mounts.
 */
const NEEDS_ENCRYPTION_SECRET: ReadonlySet<ConnectorProvider> = new Set([
  "azure_devops",
  "bitbucket",
  "digitalocean",
  "gitlab",
  "google_workspace",
  "heroku",
  "jumpcloud",
  "mongodb_atlas",
  "render",
  "slack",
]);

/**
 * The Compose files a server adds to the ones it already starts with to turn a connector on: the connector's overlay,
 * which mounts its secret file and points the app at it, and the encryption secret's overlay where the connector needs it.
 */
export function connectorComposeFiles(provider: ConnectorProvider): string[] {
  const overlay = `deploy/compose/${provider.replaceAll("_", "-")}.yaml`;
  return NEEDS_ENCRYPTION_SECRET.has(provider) ? [overlay, "compose.encryption-secret.yaml"] : [overlay];
}

/**
 * Where the provider sends the browser back after an operator approves access, for the connectors that ask for it:
 * the provider's app must list this server's origin followed by this path as a redirect address.
 */
const REDIRECT_PATHS: Partial<Record<ConnectorProvider, string>> = {
  google_workspace: "/api/connectors/google-workspace/callback",
  slack: "/api/connectors/slack/callback",
};

export function connectorRedirectPath(provider: ConnectorProvider): string | null {
  return REDIRECT_PATHS[provider] ?? null;
}
