import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import type { ConnectorProvider } from "../connectors/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

/** `needed`: only the tests an active framework needs; `every`: every test. */
export type TestSelectionMode = "needed" | "every";

export type TestSelection = {
  mode: TestSelectionMode;
  /** With no active framework every test counts, whatever the choice. */
  activeFrameworks: number;
  /** Connectors with test results or a choice of their own; `mode` is absent when a connector follows the workspace. */
  connectors: { provider: ConnectorProvider; mode?: TestSelectionMode }[];
};

function isMode(value: unknown): value is TestSelectionMode {
  return value === "needed" || value === "every";
}

function decode(value: unknown): TestSelection {
  if (!isRecord(value) || !isMode(value.mode) || typeof value.activeFrameworks !== "number" || !Array.isArray(value.connectors)) {
    throw new Error("Invalid test selection");
  }
  const connectors = value.connectors.map((connector: unknown) => {
    if (!isRecord(connector) || typeof connector.provider !== "string" || (connector.mode !== undefined && !isMode(connector.mode))) {
      throw new Error("Invalid connector test selection");
    }
    return { provider: connector.provider as ConnectorProvider, ...(connector.mode && { mode: connector.mode as TestSelectionMode }) };
  });
  return { mode: value.mode, activeFrameworks: value.activeFrameworks, connectors };
}

async function send(path: string, init: RequestInit): Promise<TestSelection> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload, response.headers.get("x-request-id") ?? undefined);
  }
  return decode(payload);
}

export const testSelectionKeys = {
  read: (access: WorkspaceAccess) => ["test-selection", ...sessionScopeKey(access)] as const,
};

export function testSelectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: testSelectionKeys.read(access),
    queryFn: ({ signal }) => send("/api/test-selection", { signal: withRequestTimeout(signal) }),
  });
}

/** Saves the workspace's choice. */
export function saveTestSelection(mode: TestSelectionMode) {
  return send("/api/test-selection", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
    signal: withRequestTimeout(),
  });
}

/** Saves a connector's own choice, or `null` to follow the workspace's. */
export function saveConnectorTestSelection(provider: ConnectorProvider, mode: TestSelectionMode | null) {
  return send(`/api/test-selection/connectors/${encodeURIComponent(provider)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
    signal: withRequestTimeout(),
  });
}
