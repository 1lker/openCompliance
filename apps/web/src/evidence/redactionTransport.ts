import { ApiError, isRecord, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REQUEST_TIMEOUT_MS, type RedactionRecord, type RedactionResponse } from "../evidence-documents/transport";
import type { components } from "../generated/schema";

export type CheckRedactionListResponse = components["schemas"]["CheckRedactionListResponse"];

export const checkRedactionKeys = {
  revision: (access: WorkspaceAccess, checkId: string, digest: string) =>
    ["checks", ...sessionScopeKey(access), checkId, digest, "redactions"] as const,
};

export class CheckRedactionApiError extends ApiError {
  constructor(status: number, readonly reason?: string) {
    super(status);
    this.name = "CheckRedactionApiError";
  }
}

function timed(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
}

async function readError(response: Response): Promise<CheckRedactionApiError> {
  try {
    const body: unknown = await response.json();
    const reason = isRecord(body) && typeof body.error === "string" ? body.error : undefined;
    return new CheckRedactionApiError(response.status, reason);
  } catch {
    return new CheckRedactionApiError(response.status);
  }
}

function isRedactionRecord(value: unknown): value is RedactionRecord {
  return isRecord(value)
    && typeof value.id === "string"
    && (value.targetKind === "document_version" || value.targetKind === "check_receipt")
    && typeof value.originalDigest === "string"
    && typeof value.redactedDigest === "string"
    && Array.isArray(value.redactedFields)
    && value.redactedFields.every((field) => typeof field === "string")
    && typeof value.reason === "string"
    && typeof value.createdAt === "string"
    && isRecord(value.createdBy)
    && typeof value.createdBy.id === "string"
    && typeof value.createdBy.displayName === "string";
}

export async function readCheckRevisionRedactions(
  checkId: string,
  digest: string,
  signal: AbortSignal,
): Promise<CheckRedactionListResponse> {
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/revisions/${encodeURIComponent(digest)}/redactions`,
    { cache: "no-store", signal: timed(signal) },
  );
  if (!response.ok) throw await readError(response);
  const payload: unknown = await response.json();
  if (
    !isRecord(payload)
    || typeof payload.originalDigest !== "string"
    || !Array.isArray(payload.redactions)
    || !payload.redactions.every(isRedactionRecord)
  ) {
    throw new Error("Invalid check redactions response");
  }
  return payload as CheckRedactionListResponse;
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
      signal: timed(signal),
    },
  );
  if (!response.ok) throw await readError(response);
  const payload: unknown = await response.json();
  if (!isRecord(payload) || !isRedactionRecord(payload.redaction)) {
    throw new Error("Invalid check redaction response");
  }
  return payload as RedactionResponse;
}
