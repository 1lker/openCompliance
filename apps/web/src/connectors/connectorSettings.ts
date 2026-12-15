import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { isRecord } from "../shared/decoders";
import type { ConnectorProvider } from "./transport";

/** Where a connection setting's value comes from. */
export type ConnectorSettingSource = "environment" | "app" | "unset";

/** One field of a connector's connection form. A secret's value never comes back from the server. */
export type ConnectorSettingField = {
  key: string;
  label: string;
  hint: string;
  secret: boolean;
  optional: boolean;
  source: ConnectorSettingSource;
  value?: string;
};

/** A connector's connection form and state, as an administrator sees it. */
export type ConnectorSettings = {
  fields: ConnectorSettingField[];
  turnedOff: boolean;
  refusal?: string;
  canSaveSecrets: boolean;
  singleSignOn: boolean;
  unreadable: string[];
};

/** How long the server takes to load its connectors again after a change, before a page reads them again. */
export const CONNECTOR_RELOAD_WAIT_MS = 2500;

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
    || typeof payload.singleSignOn !== "boolean"
    || !Array.isArray(payload.unreadable) || !payload.unreadable.every((key) => typeof key === "string")
  ) {
    throw new Error("Invalid connector settings");
  }
  return {
    fields: payload.fields,
    turnedOff: payload.turnedOff,
    ...(payload.refusal === undefined ? {} : { refusal: payload.refusal }),
    canSaveSecrets: payload.canSaveSecrets,
    singleSignOn: payload.singleSignOn,
    unreadable: payload.unreadable,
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
  changes: ConnectorSettingChange[]): Promise<ConnectorSettings> {
  return decodeConnectorSettings(await requestControlPayload(settingsPath(provider), access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ changes }),
  }));
}

export async function switchConnector(access: WorkspaceAccess, provider: ConnectorProvider, on: boolean): Promise<ConnectorSettings> {
  return decodeConnectorSettings(await requestControlPayload(`/api/connectors/${encodeURIComponent(provider)}/switch`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ on }),
  }));
}

/** A secret that holds several lines (a PEM key or certificate, a JSON key file) gets a multi-line field. */
export function isMultilineSecret(field: ConnectorSettingField): boolean {
  return field.secret && /PRIVATE_KEY|CERTIFICATE|CREDENTIALS/.test(field.key);
}
