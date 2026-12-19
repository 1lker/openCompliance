import { connectorText } from "./connectorText";
import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { isRecord } from "../shared/decoders";
import type { ConnectorProvider } from "./transport";

/**
 * Connectors that keep a token the server encrypts at rest (an OAuth grant or a stored API token), so the server also
 * needs its encryption secret, which `compose.encryption-secret.yaml` mounts. Every installed server already has it.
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

/** One Compose overlay in `deploy/compose` (its file name without `.yaml`), and the credentials it mounts. */
export type CredentialOverlay = { overlay: string; credentials: string };

/**
 * How a connector's credentials reach the server: the overlays to choose from, and whether the server takes exactly
 * one of them (`one`, a kind of credentials each) or any of them together (`any`, AWS's settings and files).
 */
export type CredentialOverlays = { pick: "one" | "any"; overlays: CredentialOverlay[] };

/** Connectors with more than one kind of credentials, each kind with its own overlay. */
const CREDENTIAL_CHOICES: Partial<Record<ConnectorProvider, CredentialOverlays>> = {
  aws: {
    pick: "any",
    overlays: [
      { overlay: "aws", get credentials() { return connectorText("connectors.awsSettings"); } },
      { overlay: "aws-config", get credentials() { return connectorText("connectors.sharedConfigFile"); } },
      { overlay: "aws-credentials", get credentials() { return connectorText("connectors.sharedCredentialsFile"); } },
    ],
  },
  azure: {
    pick: "one",
    overlays: [
      { overlay: "azure", get credentials() { return connectorText("connectors.clientSecretDetail"); } },
      { overlay: "azure-certificate", get credentials() { return connectorText("connectors.clientCertificate"); } },
    ],
  },
  azure_devops: {
    pick: "one",
    overlays: [
      { overlay: "azure-devops", get credentials() { return connectorText("connectors.clientSecretDetail"); } },
      { overlay: "azure-devops-certificate", get credentials() { return connectorText("connectors.clientCertificate"); } },
      { overlay: "azure-devops-pat", get credentials() { return connectorText("connectors.personalAccessTokenDetail"); } },
      { overlay: "azure-devops-delegated-token", get credentials() { return connectorText("connectors.delegatedToken"); } },
    ],
  },
  entra: {
    pick: "one",
    overlays: [
      { overlay: "entra", get credentials() { return connectorText("connectors.clientSecretDetail"); } },
      { overlay: "entra-certificate", get credentials() { return connectorText("connectors.clientCertificate"); } },
    ],
  },
  google_cloud: {
    pick: "one",
    overlays: [
      { overlay: "google-cloud", get credentials() { return connectorText("connectors.applicationDefaultCredentialsFile"); } },
      { overlay: "google-cloud-credentials", get credentials() { return connectorText("connectors.serviceAccountKeyFile"); } },
    ],
  },
  intune: {
    pick: "one",
    overlays: [
      { overlay: "intune", get credentials() { return connectorText("connectors.clientSecretDetail"); } },
      { overlay: "intune-certificate", get credentials() { return connectorText("connectors.clientCertificate"); } },
    ],
  },
  linear: {
    pick: "one",
    overlays: [
      { overlay: "linear", get credentials() { return connectorText("connectors.oauthAppClientSecret"); } },
      { overlay: "linear-token", get credentials() { return connectorText("connectors.oauthAccessToken"); } },
    ],
  },
  microsoft_defender_endpoint: {
    pick: "one",
    overlays: [
      { overlay: "microsoft-defender-endpoint", get credentials() { return connectorText("connectors.clientSecretDetail"); } },
      { overlay: "microsoft-defender-endpoint-certificate", get credentials() { return connectorText("connectors.clientCertificate"); } },
    ],
  },
  zendesk: {
    pick: "one",
    overlays: [
      { overlay: "zendesk-oauth", get credentials() { return connectorText("connectors.oauthAppClientSecret"); } },
      { overlay: "zendesk", get credentials() { return connectorText("connectors.apiToken"); } },
    ],
  },
  pagerduty: {
    pick: "one",
    overlays: [
      { overlay: "pagerduty", get credentials() { return connectorText("connectors.readOnlyAPIKey"); } },
      { overlay: "pagerduty-oauth", get credentials() { return connectorText("connectors.oauthAppClientSecret"); } },
    ],
  },
  render: {
    pick: "any",
    overlays: [
      { overlay: "render", get credentials() { return connectorText("connectors.apiKey"); } },
      { overlay: "render-org-audit", get credentials() { return connectorText("connectors.organizationAuditLogAPIKeyOptional"); } },
    ],
  },
  slack: {
    pick: "one",
    overlays: [
      { overlay: "slack", get credentials() { return connectorText("connectors.oauthAppClientSecret"); } },
      { overlay: "slack-token", get credentials() { return connectorText("connectors.userOAuthToken"); } },
    ],
  },
};

/** Slack sends the browser back only to an HTTPS address, so a server on plain HTTP can use only a token file. */
const HTTPS_ONLY_REDIRECT: ReadonlySet<ConnectorProvider> = new Set(["slack"]);

/**
 * Whether the provider would refuse this server's redirect address: Slack's sign-in approval needs HTTPS, so on an
 * `http:` origin its page offers the token file and no redirect address.
 */
export function redirectRefused(provider: ConnectorProvider, origin: string): boolean {
  return HTTPS_ONLY_REDIRECT.has(provider) && origin.startsWith("http:");
}

/**
 * The overlays a server can add to turn a connector on, one per kind of credentials it accepts. On an `http:` origin,
 * the kinds that need a redirect address the provider refuses are left out.
 */
export function connectorCredentialOverlays(provider: ConnectorProvider, origin: string): CredentialOverlays {
  const own = { pick: "one" as const, overlays: [{ overlay: provider.replaceAll("_", "-"), credentials: "" }] };
  const choices = CREDENTIAL_CHOICES[provider] ?? own;
  if (!redirectRefused(provider, origin)) return choices;
  return { ...choices, overlays: choices.overlays.filter(({ overlay }) => overlay !== "slack") };
}

/** Whether the connector's credentials include a secret file the server mounts (AWS can come from settings alone). */
export function hasSecretFile(provider: ConnectorProvider): boolean {
  return provider !== "aws";
}

/** Whether a server run from hand-written Compose files also adds the encryption secret's overlay for this connector. */
export function needsEncryptionSecret(provider: ConnectorProvider): boolean {
  return NEEDS_ENCRYPTION_SECRET.has(provider);
}

/** Lines that line up the comment after each code line, so a reader picks one by what it says. */
export function annotatedLines(lines: { code: string; note: string }[]): string {
  const width = Math.max(...lines.map(({ code }) => code.length));
  return lines.map(({ code, note }) => (note ? `${code.padEnd(width)}  # ${note}` : code)).join("\n");
}

/**
 * The Compose files a server run from hand-written Compose files adds to the ones it already starts with: the overlay
 * for each kind of credentials (one line each, to pick from) and the encryption secret's overlay where it is needed.
 */
export function connectorComposeLines(provider: ConnectorProvider, origin: string): string {
  const { overlays } = connectorCredentialOverlays(provider, origin);
  const lines = overlays.map(({ overlay, credentials }) => ({ code: `-f deploy/compose/${overlay}.yaml`, note: overlays.length > 1 ? credentials : "" }));
  if (needsEncryptionSecret(provider)) lines.push({ code: "-f compose.encryption-secret.yaml", note: "" });
  return annotatedLines(lines);
}

/** The `OC_CONNECTORS` line an installed server's settings file takes, one per kind of credentials to pick from. */
export function connectorSettingLines(provider: ConnectorProvider, origin: string): string {
  const { pick, overlays } = connectorCredentialOverlays(provider, origin);
  if (pick === "any" && overlays.length > 1) {
    return annotatedLines([{ code: `OC_CONNECTORS=${overlays.map(({ overlay }) => overlay).join(" ")}`, note: connectorText("connectors.leaveOutTheOnesYouDoNot") }]);
  }
  return annotatedLines(overlays.map(({ overlay, credentials }) => ({ code: `OC_CONNECTORS=${overlay}`, note: overlays.length > 1 ? credentials : "" })));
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

/** Where an installed server keeps the settings an administrator adds, and the connectors' secret files. */
export const HOST_SETTINGS_FILE = "/var/lib/opencompliance/settings.env";
export const HOST_SECRETS_DIRECTORY = "/var/lib/opencompliance/secrets/";

/** What the steps need to know about this server. */
export type ServerSetup = {
  /** The origin the server builds its redirect addresses from. */
  origin: string;
  /** Whether the one-step cloud install set the server up: `OC_CONNECTORS` and `sudo opencompliance update`. */
  hostInstall: boolean;
};

export const SERVER_SETUP_PATH = "/api/connectors/server-setup";

export async function loadServerSetup(access: WorkspaceAccess, signal: AbortSignal): Promise<ServerSetup> {
  const payload = await requestControlPayload(SERVER_SETUP_PATH, access, { signal });
  if (!isRecord(payload) || typeof payload.origin !== "string" || typeof payload.hostInstall !== "boolean") {
    throw new Error("Invalid server setup");
  }
  return { origin: payload.origin, hostInstall: payload.hostInstall };
}

export function serverSetupQueryOptions(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ["connector-server-setup", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => loadServerSetup(access, signal),
    retry: false,
    staleTime: 5 * 60_000,
  });
}
