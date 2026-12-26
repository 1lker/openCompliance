import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { reachesSection } from "../workspace-session/capabilities";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type SigningRequest = components["schemas"]["SigningRequest"];
type Input = Omit<components["schemas"]["NewSignatureRequest"], "workspaceId" | "memberId">
  | Omit<components["schemas"]["SignatureDecision"], "workspaceId" | "memberId">;

export const signatureKeys = {
  list: (access: WorkspaceAccess, policyId?: string, personal = false) =>
    ["signature-requests", ...sessionScopeKey(access), policyId ?? null, personal] as const,
  source: (access: WorkspaceAccess, item: SigningRequest) =>
    ["signature-source", ...sessionScopeKey(access), item.id, item.sourceHash] as const,
};

async function request(path: string, options?: RequestInit, endpoint = "/api/signature-requests", timeoutMs?: number) {
  const response = await fetch(endpoint + path, {
    ...options, cache: "no-store", signal: withRequestTimeout(options?.signal ?? undefined, timeoutMs),
  });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return response;
}

export async function listSignatureRequests(access: WorkspaceAccess, policyId: string | undefined, personal: boolean, before: string | null, signal: AbortSignal) {
  const params = new URLSearchParams();
  if (policyId) params.set("policyId", policyId);
  if (personal) params.set("personal", "true");
  if (before) params.set("before", before);
  const inbox = personal || !reachesSection(access, "managePolicies");
  if (inbox) params.set("requests", "true");
  const response = await request("?" + params.toString(), { signal }, inbox ? "/api/document-signatures" : "/api/signature-requests");
  const page: components["schemas"]["SigningPage"] = await response.json();
  return { items: page.items, nextBefore: page.nextBefore ?? null };
}

/** The server may write the policy as a PDF first, and wait for its turn to do so. */
export function postSignature(access: WorkspaceAccess, id: string, input: Input) {
  return request("/" + encodeURIComponent(id), {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, workspaceId: access.workspaceId, memberId: access.memberId }),
  }, undefined, LARGE_DOWNLOAD_TIMEOUT_MS);
}

export async function signatureFile(id: string, file: "source" | "signed" | "proof", signal?: AbortSignal) {
  const response = await request("/" + encodeURIComponent(id) + "/" + file, { signal });
  return response.blob();
}
