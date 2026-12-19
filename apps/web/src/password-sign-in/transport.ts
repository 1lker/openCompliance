import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { clearAccessEnded, noteSessionRefusal } from "../access-ended/accessEnded";
import { requestWorkspaceRoleResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { ApiError, readErrorCode } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { createSignInThrottledError } from "../workspace-session/signInError";

/**
 * Longest a request that checks a password may take. The server waits up to ten seconds for the check's turn and
 * then does the work, and a request given up before its answer counts as a wrong password: giving up sooner than
 * the server would use up one of the member's attempts on a password that was right.
 */
export const PASSWORD_CHECK_TIMEOUT_MS = 25_000;

/** The shortest password the server keeps (`password_too_short` below it). */
export const PASSWORD_MIN_LENGTH = 12;

/** Whether this server signs members in with a password. A failed read offers the link alone. */
export async function loadPasswordOffered(signal?: AbortSignal): Promise<boolean> {
  const response = await fetch("/api/sign-in", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  const options: unknown = await response.json();
  return isRecord(options) && options.password === true;
}

async function post(path: string, body: unknown): Promise<Response> {
  const response = await fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    signal: withRequestTimeout(undefined, PASSWORD_CHECK_TIMEOUT_MS), cache: "no-store",
  });
  if (response.status === 429) {
    throw createSignInThrottledError(response.headers.get("Retry-After"), response.headers.get("Date"));
  }
  return response;
}

/** The first step: the right password starts the second step for this browser and opens no session. */
export async function signInWithPassword(input: components["schemas"]["PasswordSignIn"]): Promise<void> {
  const response = await post("/api/sign-in/password", input);
  if (!response.ok) throw new ApiError(response.status, await readErrorCode(response));
}

/** The second step: a code from the authenticator app, or a recovery code, opens the session. */
export async function finishPasswordSignIn(input: components["schemas"]["SecondStep"]): Promise<void> {
  const response = await post("/api/sign-in/code", input);
  if (!response.ok) {
    // A reviewer whose audit access ended is told why, as after a link.
    await noteSessionRefusal(response.clone());
    throw new ApiError(response.status, await readErrorCode(response));
  }
  clearAccessEnded();
}

export type AccountSignIn = Omit<components["schemas"]["AccountSignIn"], "access">;
export type AuthenticatorSetup = Omit<components["schemas"]["AuthenticatorSetup"], "access">;

async function account(access: WorkspaceAccess, path: string, options: RequestInit) {
  const { payload } = await requestWorkspaceRoleResponse(path, access, access.role, {
    ...options,
    headers: options.body ? { "Content-Type": "application/json" } : undefined,
    signal: withRequestTimeout(options.signal ?? undefined, options.method ? PASSWORD_CHECK_TIMEOUT_MS : undefined),
  });
  return payload;
}

function decodeAccountSignIn(payload: Record<string, unknown>): AccountSignIn {
  const { offered, email, password, canReplace } = payload;
  if (typeof offered !== "boolean" || typeof canReplace !== "boolean"
    || (email !== null && email !== undefined && typeof email !== "string")
    || (password !== null && password !== undefined
      && (!isRecord(password) || typeof password.changedAt !== "string" || typeof password.recoveryCodesLeft !== "number"))) {
    throw new Error("Invalid account sign-in");
  }
  return {
    offered,
    canReplace,
    email: typeof email === "string" ? email : null,
    password: isRecord(password)
      ? { changedAt: password.changedAt as string, recoveryCodesLeft: password.recoveryCodesLeft as number }
      : null,
  };
}

/** The member's own sign-in methods. The key carries the session, so another member never reads it. */
export function accountSignInQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ["account-sign-in", ...sessionScopeKey(access)] as const,
    queryFn: async ({ signal }) => decodeAccountSignIn(await account(access, "/api/account/sign-in", { signal })),
    staleTime: 30_000,
  });
}

function decodeCodes(payload: Record<string, unknown>): string[] {
  const { codes } = payload;
  if (!Array.isArray(codes) || codes.length === 0 || !codes.every((code) => typeof code === "string")) {
    throw new Error("Invalid recovery codes");
  }
  return codes as string[];
}

/** Keeps a new password unconfirmed and answers what the authenticator app needs. Shown once. */
export async function startPassword(access: WorkspaceAccess, password: string): Promise<AuthenticatorSetup> {
  const payload = await account(access, "/api/account/password", { method: "POST", body: JSON.stringify({ password }) });
  const { secret, uri, qr } = payload;
  if (typeof secret !== "string" || typeof uri !== "string"
    || !Array.isArray(qr) || !qr.every((row) => typeof row === "string" && /^[01]+$/.test(row))) {
    throw new Error("Invalid authenticator setup");
  }
  return { secret, uri, qr: qr as string[] };
}

/** Confirms the password with a first code from the app and answers the recovery codes, once. */
export async function confirmPassword(access: WorkspaceAccess, code: string): Promise<string[]> {
  return decodeCodes(await account(access, "/api/account/password/confirm", { method: "POST", body: JSON.stringify({ code }) }));
}

export async function replaceRecoveryCodes(access: WorkspaceAccess, currentPassword: string): Promise<string[]> {
  return decodeCodes(await account(access, "/api/account/recovery-codes", {
    method: "POST", body: JSON.stringify({ currentPassword }),
  }));
}

/** A change that answers no body: the session's scope cannot be read from it, so only the status is. */
async function bare(path: string, method: "PUT" | "POST", body: unknown): Promise<void> {
  const response = await fetch(path, {
    method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    signal: withRequestTimeout(undefined, PASSWORD_CHECK_TIMEOUT_MS), cache: "no-store",
  });
  if (!response.ok) throw new ApiError(response.status, await readErrorCode(response));
}

export function changePassword(input: components["schemas"]["PasswordChange"]): Promise<void> {
  return bare("/api/account/password", "PUT", input);
}

export function removePassword(currentPassword: string): Promise<void> {
  return bare("/api/account/password/remove", "POST", { currentPassword });
}
