import type { WorkspaceAccess } from "../api";
import {
  decodeRedactionListResponse,
  decodeRedactionResponse,
  type RedactionResponse,
} from "../evidence-retention/redactionCodec";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";

export type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];

export const checkRedactionKeys = {
  all: (access: WorkspaceAccess) =>
    ["check-redactions", ...sessionScopeKey(access)] as const,
  revision: (access: WorkspaceAccess, checkId: string, digest: string) =>
    ["check-redactions", ...sessionScopeKey(access), checkId, digest] as const,
};

export async function readCheckRevisionRedactions(
  access: WorkspaceAccess,
  checkId: string,
  digest: string,
  signal: AbortSignal,
  before?: string | null,
): Promise<CheckRedactionListResponse> {
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  const query = params.size > 0 ? `?${params}` : "";
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/redactions${query}`,
    { cache: "no-store", signal: withRequestTimeout(signal) },
  );
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json();
  return decodeRedactionListResponse(
    payload,
    access,
    "Invalid check redactions response",
  );
}

export async function createCheckRevisionRedaction(
  access: WorkspaceAccess,
  checkId: string,
  digest: string,
  input: { redactedFields: string[]; reason: string },
  requestId: string,
  signal: AbortSignal,
): Promise<RedactionResponse> {
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/redactions`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        redactedFields: input.redactedFields,
        reason: input.reason,
      }),
      cache: "no-store",
      signal: withRequestTimeout(signal),
    },
  );
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json();
  return decodeRedactionResponse(payload, access, "Invalid check redaction response");
}
