import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { applyListChanges, saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { isNullableString, isNullableTimestamp, isRecord, isStringArray } from "../shared/decoders";

export type Connector = components["schemas"]["ConnectorInventoryItem"];
export type ConnectorCollectionState = components["schemas"]["ConnectorCollectionState"];
export type ConnectorProvider = components["schemas"]["ConnectorProvider"];
export type ConnectorHealth = components["schemas"]["ConnectorInventoryHealth"];
export type ResourceCheck = components["schemas"]["ConnectorResourceCheck"];
export type SecretProblem = components["schemas"]["ConnectorSecretProblem"];
export type HealthReason = components["schemas"]["ConnectorCoverageReason"];
export type Validation = { connector: Connector; resources: ResourceCheck[] };

export const INVENTORY_PATH = "/api/connectors/inventory";

/**
 * The connectors the inventory reports on. It lists each one the server sets up for the workspace, so
 * one of these it does not list is not enabled here. Every other connector is read from its own screen's data.
 */
export const INVENTORY_PROVIDERS = [
  "github", "google_workspace", "azure", "aws", "google_cloud", "entra", "okta", "rippling", "jumpcloud",
  "supabase", "vercel", "cloudflare", "netlify",
  "render", "digitalocean", "mongodb_atlas",
  "intune", "jamf_pro", "kandji",
  "azure_devops", "bitbucket", "gitlab",
  "crowdstrike_falcon", "microsoft_defender_endpoint", "datadog", "knowbe4", "onepassword", "pagerduty",
  "bamboohr", "deel", "jira", "linear", "snyk", "sophos_central", "snowflake", "tenable_vm", "qualys_vmdr",
  "fleet",
  "personio",
  "hibob",
  "auth0",
  "tailscale",
  "sentinelone",
  "oci",
  "anthropic",
  "openai",
  "clerk",
  "doppler",
  "hetzner",
  "terraform",
  "kubernetes",
  "sentry",
  "posthog",
  "notion",
  "confluence",
  "zendesk",
] as const satisfies readonly ConnectorProvider[];
export type InventoryProvider = (typeof INVENTORY_PROVIDERS)[number];

/** A provider that is connected and set up: all but the lists a workspace sends itself. */
export type ConnectedProvider = Exclude<ConnectorProvider, "custom_lists">;

export function isConnectedProvider(provider: ConnectorProvider): provider is ConnectedProvider {
  return provider !== "custom_lists";
}

export function isInventoryProvider(provider: ConnectorProvider): provider is InventoryProvider {
  return (INVENTORY_PROVIDERS as readonly ConnectorProvider[]).includes(provider);
}

/**
 * Inventory providers that delete stored credentials on disconnect and refuse inventory `/reconnect`
 * with 409 `unsupported_for_provider`: operators must reconnect them on their own provider screen.
 */
const RECONNECT_ON_OWN_SCREEN: ReadonlySet<ConnectorProvider> = new Set([
  "azure_devops",
  "bitbucket",
  "gitlab",
]);

export function reconnectsOnOwnScreen(provider: ConnectorProvider): boolean {
  return RECONNECT_ON_OWN_SCREEN.has(provider);
}

/** Inventory providers whose disconnect deletes the key, also the one saved in the app: connecting again asks for it. */
const DELETES_KEY_ON_DISCONNECT: ReadonlySet<ConnectorProvider> = new Set([
  ...RECONNECT_ON_OWN_SCREEN,
  "digitalocean",
  "jumpcloud",
  "mongodb_atlas",
  "render",
]);

export function deletesKeyOnDisconnect(provider: ConnectorProvider): boolean {
  return DELETES_KEY_ON_DISCONNECT.has(provider);
}

const collectionStates: Record<ConnectorCollectionState, true> = {
  not_configured: true,
  connected: true,
  disconnected: true,
};
const healthStates: readonly ConnectorHealth[] = ["unchecked", "healthy", "degraded", "failing", "disconnected"];
const secretProblems: readonly SecretProblem[] = ["unreadable", "refused", "invalid_key"];
const healthReasons: readonly HealthReason[] = [
  "missing_permission", "pagination_gap", "rate_limit", "source_unavailable", "credential_refused",
  "out_of_licence", "unconfirmed_roster", "setting_not_set", "overlapping_settings", "no_people_roster",
  "not_stated",
  "not_in_use",
  "too_early",
  "contradictory",
  "everything_left_out",
];

function isCollectionState(value: unknown): value is ConnectorCollectionState {
  return typeof value === "string" && Object.hasOwn(collectionStates, value);
}

function isConnector(value: unknown): value is Connector {
  return isRecord(value)
    && typeof value.provider === "string" && isInventoryProvider(value.provider as ConnectorProvider)
    && isCollectionState(value.collection)
    && healthStates.includes(value.health as ConnectorHealth)
    && (value.healthReason === null || healthReasons.includes(value.healthReason as HealthReason))
    && isStringArray(value.resources)
    && typeof value.partLeftOut === "boolean"
    && isRecord(value.secretReference) && typeof value.secretReference.reference === "string"
    && (value.secretReference.source === "file" || value.secretReference.source === "setting")
    && isNullableString(value.previousSecretReference)
    && isNullableTimestamp(value.rotatedAt) && isNullableTimestamp(value.lastAttemptAt) && isNullableTimestamp(value.lastCompleteRunAt)
    && isNullableTimestamp(value.nextRunAt)
    && (value.collectedResource === null || (isRecord(value.collectedResource)
      && typeof value.collectedResource.resource === "string" && typeof value.collectedResource.selected === "boolean"))
    && (value.secretProblem === null || secretProblems.includes(value.secretProblem as SecretProblem))
    && (value.lastRunCoverage === null || value.lastRunCoverage === "complete" || value.lastRunCoverage === "incomplete")
    && (value.disconnected === null || (isRecord(value.disconnected) && isNullableTimestamp(value.disconnected.at)
      && isRecord(value.disconnected.by) && typeof value.disconnected.by.id === "string"
      && typeof value.disconnected.by.displayName === "string" && typeof value.disconnected.by.active === "boolean"))
    && isRecord(value.actions)
    && typeof value.actions.changeScope === "boolean" && typeof value.actions.rotateSecret === "boolean";
}

function isResourceCheck(value: unknown): value is ResourceCheck {
  return isRecord(value) && typeof value.resource === "string" && typeof value.reachable === "boolean"
    && Array.isArray(value.missingPermissions);
}

function decodeValidation(payload: Record<string, unknown>): Validation {
  if (!isConnector(payload.connector) || !Array.isArray(payload.resources) || !payload.resources.every(isResourceCheck)) {
    throw new Error("Invalid connector validation");
  }
  return { connector: payload.connector, resources: payload.resources };
}

function decodeConnector(payload: Record<string, unknown>): Connector {
  if (!isConnector(payload.connector)) throw new Error("Invalid connector");
  return payload.connector;
}

function write(access: WorkspaceAccess, path: string, method: "POST" | "PUT", body?: object) {
  return requestControlPayload(path, access, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
}

const actionPath = (provider: ConnectorProvider, action: string) => `${INVENTORY_PATH}/${provider}/${action}`;

/** A connector the server turned off because it refused its saved settings, with which setting is wrong and how. */
export type ConnectorRefusal = { provider: ConnectorProvider; reason: string };

function isRefusal(value: unknown): value is ConnectorRefusal {
  return isRecord(value) && typeof value.provider === "string" && typeof value.reason === "string";
}

/** The inventory, and the connectors the server refused at its last start or reload (absent from an older server). */
export async function loadInventoryRead(access: WorkspaceAccess, signal: AbortSignal): Promise<{
  connectors: Connector[];
  refused: ConnectorRefusal[];
}> {
  const payload = await requestControlPayload(INVENTORY_PATH, access, { signal });
  if (!Array.isArray(payload.connectors) || !payload.connectors.every(isConnector)
    || (payload.refused !== undefined && (!Array.isArray(payload.refused) || !payload.refused.every(isRefusal)))) {
    throw new Error("Invalid connector inventory");
  }
  return { connectors: payload.connectors, refused: payload.refused ?? [] };
}

export async function loadInventory(access: WorkspaceAccess, signal: AbortSignal): Promise<Connector[]> {
  return (await loadInventoryRead(access, signal)).connectors;
}

/** Saves only the repositories the person added or removed: one that someone else selected since `connector` was read stays. */
export async function changeScope(access: WorkspaceAccess, connector: Connector, resources: string[]): Promise<Connector> {
  return saveOverRead({
    opened: connector,
    save: async (read) => decodeConnector(await write(access, actionPath(connector.provider, "scope"), "PUT", {
      resources: applyListChanges(connector.resources, resources, read.resources), expectedResources: read.resources,
    })),
    reload: async () => {
      const saved = (await loadInventory(access, withRequestTimeout())).find(({ provider }) => provider === connector.provider);
      if (!saved) throw new Error("The connector is no longer listed");
      return saved;
    },
    changesForm: () => false,
  });
}

export async function rotateSecretReference(access: WorkspaceAccess, provider: ConnectorProvider, reference: string): Promise<Validation> {
  return decodeValidation(await write(access, actionPath(provider, "secret-reference"), "PUT", { reference }));
}

export async function setConnected(access: WorkspaceAccess, provider: ConnectorProvider, connected: boolean): Promise<Connector> {
  return decodeConnector(await write(access, actionPath(provider, connected ? "reconnect" : "disconnect"), "POST"));
}

/** GitHub repositories as `owner/name`, one per line or separated by commas. */
export function parseRepositories(text: string): string[] | null {
  const items = text.split(/[\n,]/).map((item) => item.trim()).filter(Boolean);
  const valid = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
  if (items.length === 0 || items.some((item) => !valid.test(item) || item.split("/").some((part) => part === "." || part === ".."))) {
    return null;
  }
  return [...new Map(items.map((item) => [item.toLowerCase(), item])).values()];
}
