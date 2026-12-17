import type { WorkspaceAccess } from "../api";
import { isApiTokenRow, isExpiryChoice, VALUE, type ApiTokenRow, type ExpiryChoice } from "../api-tokens/transport";
import { isPersonOf } from "../people/personRecord";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord, isTimestamp } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";

export type AiAssistantTokenRow = ApiTokenRow;

function isAiAssistantTokenRow(value: unknown): value is AiAssistantTokenRow {
  return isApiTokenRow(value)
    && typeof value.allowsChanges === "boolean"
    && (value.allowsRecordChanges === undefined || (value.allowsChanges && value.allowsRecordChanges === true))
    && (value.allowsExtendedRecords === undefined || (value.allowsRecordChanges === true && value.allowsExtendedRecords === true));
}

/** AI assistant access as the signed-in member reads it: whether the MCP server is on, and their own tokens. */
export type AiAssistantAccess = {
  enabled: boolean;
  changedBy: PersonRecord | null;
  changedAt: string | null;
  /** The server's path on this deployment, joined to the address the browser uses. */
  serverPath: string;
  tokens: AiAssistantTokenRow[];
  expiry: ExpiryChoice;
  requestsPerMinute: number;
  /** Whether this member's role may let an assistant make changes; only then does creating a token offer it. */
  mayAllowChanges: boolean;
};

export type CreatedAiAssistantToken = { token: AiAssistantTokenRow; value: string | null };

const accessPath = "/api/ai-assistant";

export const aiAssistantKeys = {
  access: (access: WorkspaceAccess) => ["ai-assistant", ...sessionScopeKey(access)] as const,
};

/** The read routes answer for the member whose session sent the request; any other answer is not this member's. */
export class AiAssistantScopeError extends Error {}

async function request(path: string, access: WorkspaceAccess, options: RequestInit): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new AiAssistantScopeError();
  }
  return payload;
}

function isPerson(value: unknown): value is PersonRecord {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function decodeAccess(payload: Record<string, unknown>): AiAssistantAccess {
  const { enabled, changedBy, changedAt, serverPath, tokens, expiry, requestsPerMinute, mayAllowChanges } = payload;
  if (typeof enabled !== "boolean" || (changedBy !== null && !isPerson(changedBy))
    || (changedAt !== null && !isTimestamp(changedAt)) || typeof serverPath !== "string" || !serverPath.startsWith("/api/")
    || !Array.isArray(tokens) || !tokens.every(isAiAssistantTokenRow) || !isExpiryChoice(expiry)
    || typeof requestsPerMinute !== "number" || !Number.isSafeInteger(requestsPerMinute)
    || typeof mayAllowChanges !== "boolean") {
    throw new Error("Invalid AI assistant access");
  }
  return { enabled, changedBy, changedAt, serverPath, tokens, expiry, requestsPerMinute, mayAllowChanges };
}

export async function readAiAssistantAccess(access: WorkspaceAccess, signal: AbortSignal): Promise<AiAssistantAccess> {
  return decodeAccess(await request(accessPath, access, { signal }));
}

export async function setAiAssistantAccess(access: WorkspaceAccess, enabled: boolean, signal: AbortSignal) {
  return decodeAccess(await request(accessPath, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
    signal,
  }));
}

/** What a new token is created with; `allowChanges` lets the assistant make changes as the member, and is off unless chosen. */
export type NewAiAssistantToken = { name: string; expiresOn: string; allowChanges: boolean; allowRecordChanges: boolean; allowExtendedRecords: boolean };

export async function createAiAssistantToken(access: WorkspaceAccess, input: NewAiAssistantToken,
  requestId: string, signal: AbortSignal): Promise<CreatedAiAssistantToken> {
  const { token, value } = await request(`${accessPath}/tokens`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...input, requestId }),
    signal,
  });
  if (!isAiAssistantTokenRow(token) || (value !== null && (typeof value !== "string" || !VALUE.test(value)
    || !value.startsWith(token.hint)))) {
    throw new Error("Invalid created AI assistant token");
  }
  return { token, value };
}

export async function revokeAiAssistantToken(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<AiAssistantTokenRow> {
  const { token } = await request(`${accessPath}/tokens/${encodeURIComponent(id)}/revoke`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
    signal,
  });
  if (!isAiAssistantTokenRow(token) || token.id !== id || token.state !== "revoked") {
    throw new Error("Invalid revoked AI assistant token");
  }
  return token;
}

/** The parameters an AI assistant's sign-in (OAuth) puts in the address of Settings, AI assistants. */
export const AUTHORIZATION_KEYS = [
  "client_id",
  "redirect_uri",
  "response_type",
  "code_challenge",
  "code_challenge_method",
  "state",
  "resource",
  "scope",
] as const;
export type AuthorizationRequest = Partial<Record<(typeof AUTHORIZATION_KEYS)[number], string>>;

/** The sign-in request the address carries, when an assistant sent the member here to allow it. */
export function authorizationRequest(search: string): AuthorizationRequest | undefined {
  const params = new URLSearchParams(search);
  if (!params.has("client_id") && !params.has("response_type")) return undefined;
  const request: AuthorizationRequest = {};
  for (const key of AUTHORIZATION_KEYS) {
    const value = params.get(key);
    if (value !== null) request[key] = value;
  }
  return request;
}

/** What the member is asked to allow. */
export type AuthorizationPrompt = {
  clientName: string;
  /** Where the browser returns: the client's scheme and host. */
  returnsTo: string;
  enabled: boolean;
  /** The client asked to make changes as the member, not only to read. */
  requestsChanges: boolean;
  /** The error the client is sent back with, when its request cannot be allowed. */
  problem: string | null;
};

export async function readAuthorization(access: WorkspaceAccess, authorization: AuthorizationRequest,
  signal: AbortSignal): Promise<AuthorizationPrompt> {
  const query = new URLSearchParams(authorization as Record<string, string>).toString();
  const { clientName, returnsTo, enabled, requestsChanges, problem } =
    await request(`/api/oauth/authorize?${query}`, access, { signal });
  if (typeof clientName !== "string" || typeof returnsTo !== "string" || typeof enabled !== "boolean"
    || typeof requestsChanges !== "boolean" || (problem !== null && typeof problem !== "string")) {
    throw new Error("Invalid AI assistant sign-in request");
  }
  return { clientName, returnsTo, enabled, requestsChanges, problem };
}

/** The member's answer: whether to allow the assistant, and whether it may make changes, not only read. */
export type AuthorizationDecision = { allow: boolean; allowChanges: boolean; allowRecordChanges: boolean; allowExtendedRecords: boolean };

/** Allows or refuses the assistant; answers where the browser goes next. */
export async function decideAuthorization(access: WorkspaceAccess, authorization: AuthorizationRequest,
  { allow, allowChanges, allowRecordChanges, allowExtendedRecords }: AuthorizationDecision, signal: AbortSignal): Promise<string> {
  const { redirectTo } = await request("/api/oauth/authorize", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ request: authorization, allow, allowChanges, allowRecordChanges, allowExtendedRecords }),
    signal,
  });
  if (typeof redirectTo !== "string") throw new Error("Invalid AI assistant sign-in answer");
  return redirectTo;
}
