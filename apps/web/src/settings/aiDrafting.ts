import type { components } from "../generated/schema";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";

export type DraftingSettings = Omit<components["schemas"]["DraftingSettings"], "access">;
type SaveInput = Omit<components["schemas"]["SaveDraftingSettings"], "workspaceId" | "memberId">;

export const draftingKey = (access: WorkspaceAccess) => ["ai-drafting", ...sessionScopeKey(access)] as const;

function settings(payload: Record<string, unknown>): DraftingSettings {
  const { enabled, baseUrl, model, hasKey, version } = payload;
  if (typeof enabled !== "boolean" || typeof baseUrl !== "string" || typeof model !== "string"
    || typeof hasKey !== "boolean" || typeof version !== "number" || !Number.isSafeInteger(version)) {
    throw new Error("Invalid drafting settings");
  }
  return { enabled, baseUrl, model, hasKey, version };
}

export async function readDrafting(access: WorkspaceAccess, signal: AbortSignal) {
  return settings(await requestControlPayload("/api/ai-drafting/settings", access, {
    signal: withRequestTimeout(signal),
  }));
}

export async function saveDrafting(access: WorkspaceAccess,
  input: SaveInput) {
  return settings(await requestControlPayload("/api/ai-drafting/settings", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, workspaceId: access.workspaceId, memberId: access.memberId }),
    signal: withRequestTimeout(),
  }));
}

// Leave time for the API to return its failure after the 10-second connection probe.
const CONNECTION_TEST_TIMEOUT_MS = 15_000;

export async function testDrafting(access: WorkspaceAccess) {
  const payload = await requestControlPayload("/api/ai-drafting/test", access, {
    method: "POST",
    signal: withRequestTimeout(undefined, CONNECTION_TEST_TIMEOUT_MS),
  });
  if (payload.text !== "OK") throw new Error("Connection failed");
}
