import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";

export type SigningRequest = components["schemas"]["SigningRequest"];
type Input = Omit<components["schemas"]["NewSignatureRequest"], "workspaceId" | "memberId">
  | Omit<components["schemas"]["SignatureDecision"], "workspaceId" | "memberId">;

export const signatureKeys = {
  list: (access: WorkspaceAccess, policyId?: string, personal = false) =>
    ["signature-requests", ...sessionScopeKey(access), policyId ?? null, personal] as const,
  source: (access: WorkspaceAccess, item: SigningRequest) =>
    ["signature-source", ...sessionScopeKey(access), item.id, item.sourceHash] as const,
};

async function request(path: string, options?: RequestInit) {
  const response = await fetch("/api/signature-requests" + path, {
    ...options, cache: "no-store", signal: withRequestTimeout(options?.signal ?? undefined),
  });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return response;
}

export async function listSignatureRequests(policyId: string | undefined, personal: boolean, before: string | null, signal: AbortSignal) {
  const params = new URLSearchParams();
  if (policyId) params.set("policyId", policyId);
  if (personal) params.set("personal", "true");
  if (before) params.set("before", before);
  const response = await request("?" + params.toString(), { signal });
  const page: components["schemas"]["SigningPage"] = await response.json();
  return { items: page.items, nextBefore: page.nextBefore ?? null };
}

export function postSignature(access: WorkspaceAccess, id: string, input: Input) {
  return request("/" + encodeURIComponent(id), {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, workspaceId: access.workspaceId, memberId: access.memberId }),
  });
}

export async function signatureFile(id: string, file: "source" | "signed" | "proof", signal?: AbortSignal) {
  const response = await request("/" + encodeURIComponent(id) + "/" + file, { signal });
  return response.blob();
}
