import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNullableString, isNullableTimestamp, isRecord, isStringArray } from "../shared/decoders";

export type Connector = components["schemas"]["ConnectorInventoryItem"];
export type ConnectorCollectionState = components["schemas"]["ConnectorCollectionState"];
export type ConnectorProvider = components["schemas"]["ConnectorProvider"];
export type ConnectorHealth = components["schemas"]["ConnectorInventoryHealth"];
export type ResourceCheck = components["schemas"]["ConnectorResourceCheck"];
export type ResourceProblem = components["schemas"]["ConnectorResourceProblem"];
export type SecretProblem = components["schemas"]["ConnectorSecretProblem"];
export type HealthReason = components["schemas"]["ConnectorCoverageReason"];
export type Validation = { connector: Connector; resources: ResourceCheck[] };

export const INVENTORY_PATH = "/api/connectors/inventory";

/**
 * The connectors the inventory reports on. It lists each one the server sets up for the workspace, so
 * one of these it does not list is not enabled here. Every other connector is read from its own screen's data.
 */
export const INVENTORY_PROVIDERS = [
  "github", "google_workspace", "azure", "aws", "entra", "okta", "rippling", "jumpcloud",
  "supabase", "vercel", "cloudflare", "netlify",
  "heroku", "render", "digitalocean", "mongodb_atlas",
  "intune", "jamf_pro", "kandji",
  "azure_devops", "bitbucket", "gitlab",
  "crowdstrike_falcon", "microsoft_defender_endpoint", "datadog", "knowbe4", "onepassword", "pagerduty",
  "bamboohr", "deel", "jira", "linear", "snyk", "sophos_central", "snowflake",
] as const satisfies readonly ConnectorProvider[];
export type InventoryProvider = (typeof INVENTORY_PROVIDERS)[number];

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

const collectionStates: Record<ConnectorCollectionState, true> = {
  not_configured: true,
  connected: true,
  disconnected: true,
};
const healthStates: readonly ConnectorHealth[] = ["unchecked", "healthy", "degraded", "failing", "disconnected"];
const secretProblems: readonly SecretProblem[] = ["unreadable", "refused", "invalid_key"];
const healthReasons: readonly HealthReason[] = [
  "missing_permission", "pagination_gap", "rate_limit", "source_unavailable",
  "out_of_licence", "unconfirmed_roster", "setting_not_set", "overlapping_settings",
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
    && isRecord(value.actions) && typeof value.actions.validate === "boolean"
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

type InventoryScope = Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">;
type InventoryListener = (items: Connector[]) => void;
type InventoryNeededListener = () => void;
type InventoryChangedListener = () => void;
type ConnectorUpdatedListener = (connector: Connector) => void;

function inventoryScopeKey(access: InventoryScope): string {
  return `${access.workspaceId}:${access.memberId}:${access.role}`;
}

function createScopedRegistry<Args extends unknown[]>() {
  const buckets = new Map<string, Set<(...args: Args) => void>>();
  return {
    subscribe(access: InventoryScope, listener: (...args: Args) => void): () => void {
      const key = inventoryScopeKey(access);
      let bucket = buckets.get(key);
      if (!bucket) {
        bucket = new Set();
        buckets.set(key, bucket);
      }
      bucket.add(listener);
      return () => {
        const current = buckets.get(key);
        if (!current) return;
        current.delete(listener);
        if (current.size === 0) buckets.delete(key);
      };
    },
    notify(access: InventoryScope, ...args: Args): void {
      const listeners = buckets.get(inventoryScopeKey(access));
      if (!listeners) return;
      for (const listener of [...listeners]) {
        listener(...args);
      }
    },
  };
}

const inventoryRegistry = createScopedRegistry<[Connector[]]>();
const inventoryNeededRegistry = createScopedRegistry<[]>();
const inventoryChangedRegistry = createScopedRegistry<[]>();
const connectorUpdatedRegistry = createScopedRegistry<[Connector]>();

/**
 * Subscribes to successful `loadInventory` reads for the same `(workspaceId, memberId, role)` scope
 * so shared chrome (e.g. `ConnectorsShell`) stays in sync without issuing duplicate network reads.
 */
export function subscribeInventory(access: InventoryScope, listener: InventoryListener): () => void {
  return inventoryRegistry.subscribe(access, listener);
}

/**
 * Subscribes to signals from screens that conditionally skip `loadInventory` (e.g. `/github` when
 * GitHub is not yet configured) so `ConnectorsShell` can fall back to reading inventory itself.
 */
export function subscribeInventoryNeeded(access: InventoryScope, listener: InventoryNeededListener): () => void {
  return inventoryNeededRegistry.subscribe(access, listener);
}

/** Signals that a screen which normally loads inventory skipped doing so for this scope. */
export function notifyInventoryNotLoaded(access: InventoryScope): void {
  inventoryNeededRegistry.notify(access);
}

/**
 * Subscribes to single-connector state updates (such as `setConnected` disconnect/reconnect) for the
 * same `(workspaceId, memberId, role)` scope so shared chrome reflects changes immediately.
 */
export function subscribeConnectorUpdated(access: InventoryScope, listener: ConnectorUpdatedListener): () => void {
  return connectorUpdatedRegistry.subscribe(access, listener);
}

/**
 * Subscribes to connection state mutations outside `/api/connectors/inventory` (e.g. GitLab,
 * Bitbucket, Azure DevOps) so `ConnectorsShell` refreshes its sidebar inventory immediately.
 */
export function subscribeInventoryChanged(access: InventoryScope, listener: InventoryChangedListener): () => void {
  return inventoryChangedRegistry.subscribe(access, listener);
}

/** Signals that a provider's connection state changed outside `/api/connectors/inventory`. */
export function notifyInventoryChanged(access: InventoryScope): void {
  inventoryChangedRegistry.notify(access);
}

export async function loadInventory(access: WorkspaceAccess, signal: AbortSignal): Promise<Connector[]> {
  const payload = await requestControlPayload(INVENTORY_PATH, access, { signal });
  if (!Array.isArray(payload.connectors) || !payload.connectors.every(isConnector)) {
    throw new Error("Invalid connector inventory");
  }
  const items = payload.connectors;
  inventoryRegistry.notify(access, items);
  return items;
}

export async function validateConnector(access: WorkspaceAccess, provider: ConnectorProvider): Promise<Validation> {
  return decodeValidation(await write(access, actionPath(provider, "validate"), "POST"));
}

export async function changeScope(access: WorkspaceAccess, provider: ConnectorProvider, resources: string[]): Promise<Connector> {
  return decodeConnector(await write(access, actionPath(provider, "scope"), "PUT", { resources }));
}

export async function rotateSecretReference(access: WorkspaceAccess, provider: ConnectorProvider, reference: string): Promise<Validation> {
  return decodeValidation(await write(access, actionPath(provider, "secret-reference"), "PUT", { reference }));
}

export async function setConnected(access: WorkspaceAccess, provider: ConnectorProvider, connected: boolean): Promise<Connector> {
  const connector = decodeConnector(await write(access, actionPath(provider, connected ? "reconnect" : "disconnect"), "POST"));
  connectorUpdatedRegistry.notify(access, connector);
  return connector;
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
