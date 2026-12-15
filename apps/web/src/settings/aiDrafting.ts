import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export interface DraftingSettings {
  enabled: boolean;
  allowLocal: boolean;
  baseUrl: string;
  model: string;
  hasKey: boolean;
  version: number;
}

export const draftingKey = (access: WorkspaceAccess) => ["ai-drafting", ...sessionScopeKey(access)] as const;

function settings(payload: Record<string, unknown>): DraftingSettings {
  const { enabled, allowLocal, baseUrl, model, hasKey, version } = payload;
  if (typeof allowLocal !== "boolean" || typeof enabled !== "boolean" || typeof baseUrl !== "string" || typeof model !== "string"
    || typeof hasKey !== "boolean" || typeof version !== "number" || !Number.isSafeInteger(version)) {
    throw new Error("Invalid drafting settings");
  }
  return { enabled, allowLocal, baseUrl, model, hasKey, version };
}

export async function readDrafting(access: WorkspaceAccess, signal: AbortSignal) {
  return settings(await requestControlPayload("/api/ai-drafting/settings", access, {
    signal: withRequestTimeout(signal),
  }));
}

export async function saveDrafting(access: WorkspaceAccess,
  input: Omit<DraftingSettings, "hasKey"> & { apiKey?: string }) {
  return settings(await requestControlPayload("/api/ai-drafting/settings", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, workspaceId: access.workspaceId, memberId: access.memberId }),
    signal: withRequestTimeout(),
  }));
}

export async function testDrafting(access: WorkspaceAccess) {
  const payload = await requestControlPayload("/api/ai-drafting/test", access, {
    method: "POST",
    signal: withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS),
  });
  if (payload.text !== "OK") throw new Error("Connection failed");
}
