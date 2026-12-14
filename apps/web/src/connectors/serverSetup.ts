import type { ConnectorProvider } from "./transport";

/**
 * Connectors without a Compose overlay of their own: Email domains needs no setting at all, and People joins reads what
 * the HR connectors and uploads record. Every other connector's overlay is `deploy/compose/<provider with dashes>.yaml`.
 */
const NO_OVERLAY: ReadonlySet<ConnectorProvider> = new Set(["email_domain", "people_joins"]);

/** The Compose overlay that mounts a connector's secret file and points the app at it, or null when it has none. */
export function connectorOverlay(provider: ConnectorProvider): string | null {
  return NO_OVERLAY.has(provider) ? null : `deploy/compose/${provider.replaceAll("_", "-")}.yaml`;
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
