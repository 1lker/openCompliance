import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { refusalReasonText } from "./serverText";
import { setConnected, type ConnectorProvider } from "./transport";

/** Where a connection setting's value comes from. */
export type ConnectorSettingSource = "environment" | "app" | "unset";

/** One field of a connector's connection form. A secret's value never comes back from the server. */
export type ConnectorSettingField = {
  key: string;
  label: string;
  hint: string;
  secret: boolean;
  optional: boolean;
  /** One of the form's alternatives: one of them is needed, so none is optional by itself. */
  alternative: boolean;
  /** Changing it sends the saved secrets to another address, so they are entered again with it. */
  movesSecrets?: boolean;
  source: ConnectorSettingSource;
  value?: string;
};

/** A connector's connection form and state, as an administrator sees it. */
export type ConnectorSettings = {
  fields: ConnectorSettingField[];
  turnedOff: boolean;
  refusal?: string;
  canSaveSecrets: boolean;
  verifiedAccount: boolean;
  /** The server's environment connects it by itself, also after the values saved in the app are removed. */
  serverConnects: boolean;
  unreadable: string[];
  /** When the server last loaded its connectors; null before it reports one. */
  loadedAt: string | null;
};

/**
 * When a page reads again after a change to a connector's settings: the server loads every connector again, which
 * usually takes a moment, so the second read covers a server that took longer.
 */
const CONNECTOR_RELOAD_READS_MS = [2500, 8000] as const;

/** A listener may answer with a promise that settles once its screen has read again. */
type ReloadListener = () => unknown;

const reloadListeners = new Set<ReloadListener>();

/**
 * For a screen that keeps a connector's state outside the query cache (the Connectors list, the GitHub and Google
 * Workspace pages): runs `listener` each time the server has loaded its connectors again. Returns the unsubscribe.
 */
export function onConnectorsReloaded(listener: ReloadListener): () => void {
  reloadListeners.add(listener);
  return () => { reloadListeners.delete(listener); };
}

/**
 * Reads the workspace again once the server has loaded its connectors: the query cache and the screens above. Settles
 * when they have read, whether or not a read failed.
 */
export async function readAgainNow(queryClient: QueryClient): Promise<void> {
  await Promise.allSettled([queryClient.invalidateQueries(), ...[...reloadListeners].map((listener) => listener())]);
}

/**
 * Call after a connector's settings or switch changed. Every read of the workspace is made again once the server has
 * loaded its connectors: the query cache is invalidated and the screens above are told. The timers belong to the page,
 * not to the drawer that saved, so closing the drawer does not cancel them.
 */
export function readAgainAfterConnectorReload(queryClient: QueryClient): void {
  for (const wait of CONNECTOR_RELOAD_READS_MS) {
    window.setTimeout(() => void readAgainNow(queryClient), wait);
  }
}

/**
 * Call after a disconnect that deleted the connector's key: its connection form asks for one at once, and the rest is
 * read again once the server has loaded its connectors without it.
 */
export function readAgainAfterKeyDeleted(queryClient: QueryClient, access: WorkspaceAccess, provider: ConnectorProvider): void {
  void queryClient.invalidateQueries({ queryKey: connectorSettingsKey(access, provider), exact: true });
  readAgainAfterConnectorReload(queryClient);
}

/** How long a save waits for the server to load its connectors again, and how often it asks meanwhile. */
const RELOAD_WAIT_MS = 30_000;
const RELOAD_ASK_MS = 1_000;

/**
 * After a save: reads the connector's settings until the server has loaded its connectors again (`loadedAt` changed
 * from `before`), so the page learns whether the server took the saved settings or refused them. A read that fails
 * while the server restarts is asked again. Undefined when the server has not loaded them again in time.
 */
export async function settingsAfterReload(access: WorkspaceAccess, provider: ConnectorProvider,
  before: string | null, signal: AbortSignal): Promise<ConnectorSettings | undefined> {
  const until = Date.now() + RELOAD_WAIT_MS;
  while (Date.now() < until && !signal.aborted) {
    await new Promise((resolve) => window.setTimeout(resolve, RELOAD_ASK_MS));
    try {
      const current = decodeConnectorSettings(
        await requestControlPayload(settingsPath(provider), access, { signal: withRequestTimeout(signal, RELOAD_ASK_MS * 5) }),
      );
      if (current.loadedAt !== before) return current;
    } catch {
      // The server is between two loads; ask again.
    }
  }
  return undefined;
}

/** A refusal names settings by their server names; the form shows each by its label. */
export function refusalText(refusal: string, fields: readonly ConnectorSettingField[]): string {
  return refusalReasonText(fields.reduce((text, field) => text.split(field.key).join(`"${field.label}"`), refusal));
}

/** One field of a save: a new value, or null to forget the saved one. */
export type ConnectorSettingChange = { key: string; value: string | null };

const SOURCES: ReadonlySet<string> = new Set<ConnectorSettingSource>(["environment", "app", "unset"]);

function settingsPath(provider: ConnectorProvider) {
  return `/api/connectors/${encodeURIComponent(provider)}/settings`;
}

function isField(value: unknown): value is ConnectorSettingField {
  return isRecord(value)
    && typeof value.key === "string" && value.key.startsWith("OPEN_COMPLIANCE_")
    && typeof value.label === "string" && value.label.length > 0
    && typeof value.hint === "string"
    && typeof value.secret === "boolean"
    && typeof value.optional === "boolean"
    && typeof value.alternative === "boolean"
    && (value.movesSecrets === undefined || typeof value.movesSecrets === "boolean")
    && typeof value.source === "string" && SOURCES.has(value.source)
    && (value.value === undefined || (typeof value.value === "string" && !value.secret));
}

export function decodeConnectorSettings(payload: unknown): ConnectorSettings {
  if (
    !isRecord(payload)
    || !Array.isArray(payload.fields) || !payload.fields.every(isField)
    || typeof payload.turnedOff !== "boolean"
    || (payload.refusal !== undefined && typeof payload.refusal !== "string")
    || typeof payload.canSaveSecrets !== "boolean"
    || !Array.isArray(payload.unreadable) || !payload.unreadable.every((key) => typeof key === "string")
    || (payload.loadedAt !== null && typeof payload.loadedAt !== "string")
  ) {
    throw new Error("Invalid connector settings");
  }
  return {
    fields: payload.fields,
    turnedOff: payload.turnedOff,
    ...(payload.refusal === undefined ? {} : { refusal: payload.refusal }),
    canSaveSecrets: payload.canSaveSecrets,
    verifiedAccount: payload.verifiedAccount === true,
    serverConnects: payload.serverConnects === true,
    unreadable: payload.unreadable,
    loadedAt: payload.loadedAt,
  };
}

export function connectorSettingsKey(access: WorkspaceAccess, provider: ConnectorProvider) {
  return ["connector-settings", provider, ...sessionScopeKey(access)] as const;
}

export function connectorSettingsQueryOptions(access: WorkspaceAccess, provider: ConnectorProvider) {
  return queryOptions({
    queryKey: connectorSettingsKey(access, provider),
    queryFn: async ({ signal }) => decodeConnectorSettings(await requestControlPayload(settingsPath(provider), access, { signal })),
    retry: false,
  });
}

export async function saveConnectorSettings(access: WorkspaceAccess, provider: ConnectorProvider,
  changes: ConnectorSettingChange[], replace = false): Promise<ConnectorSettings> {
  return decodeConnectorSettings(await requestControlPayload(settingsPath(provider), access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(replace ? { changes, replace } : { changes }),
  }));
}

/** Thrown when every setting of the connector comes from the server's environment: the app holds nothing to remove. */
export class ConnectionSetOnServerError extends Error {}

/**
 * Removes a connection: every setting the app saved for the connector (account details and keys) is forgotten, so
 * the server stops running it and its page offers Connect again, unless the server's environment connects it by itself.
 * Earlier runs and results are not touched. Resolves once the server has loaded its connectors again, or after the wait
 * for it ran out, with whether the server's environment still connects it.
 */
export async function removeConnection(
  access: WorkspaceAccess,
  provider: ConnectorProvider,
  isDisconnected: boolean,
  signal: AbortSignal,
): Promise<boolean> {
  const current = decodeConnectorSettings(await requestControlPayload(settingsPath(provider), access, { signal }));
  const changes = current.fields.filter((field) => field.source === "app").map((field) => ({ key: field.key, value: null }));
  if (changes.length === 0) throw new ConnectionSetOnServerError();
  // A removed connection must not stay "disconnected": connecting it again would otherwise save its keys and still
  // show it stopped, with Reconnect as one more step.
  // One that the server's environment connects by itself stays disconnected: it would read again, unasked.
  const reconnects = isDisconnected && !current.serverConnects;
  if (reconnects) await setConnected(access, provider, true);
  let saved: ConnectorSettings;
  try {
    saved = await saveConnectorSettings(access, provider, changes);
  } catch (error) {
    // Nothing was removed, so the connection goes back to stopped rather than quietly running again.
    if (reconnects) await setConnected(access, provider, false).catch(() => undefined);
    throw error;
  }
  await settingsAfterReload(access, provider, saved.loadedAt, signal);
  return saved.serverConnects;
}

export async function switchConnector(access: WorkspaceAccess, provider: ConnectorProvider, on: boolean): Promise<ConnectorSettings> {
  return decodeConnectorSettings(await requestControlPayload(`/api/connectors/${encodeURIComponent(provider)}/switch`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ on }),
  }));
}

/** Certificates of a private authority: kept like a secret, but no credential that can be replaced on its own. */
export const certificateSettings: ReadonlySet<string> = new Set([
  "OPEN_COMPLIANCE_GITHUB_CA_FILE",
  "OPEN_COMPLIANCE_KUBERNETES_CA_FILE",
  "OPEN_COMPLIANCE_TERRAFORM_CA_FILE",
]);

/** A secret that holds several lines (a PEM key or certificate, a JSON key file) gets a multi-line field. */
export function isMultilineSecret(field: ConnectorSettingField): boolean {
  return field.secret && (certificateSettings.has(field.key) || /PRIVATE_KEY|CERTIFICATE|CREDENTIALS/.test(field.key));
}
