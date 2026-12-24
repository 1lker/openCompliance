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
import { decodePasskeys, type Passkey } from "./passkeys";
import { STALE_TIME } from "../shared/queryTiming";

/**
 * Longest a request that checks a password may take. The server waits up to ten seconds for the check's turn and
 * then does the work, and a request given up before its answer counts as a wrong password: giving up sooner than
 * the server would use up one of the member's attempts on a password that was right.
 */
export const PASSWORD_CHECK_TIMEOUT_MS = 25_000;

/** The shortest password the server keeps (`password_too_short` below it). */
export const PASSWORD_MIN_LENGTH = 12;

/** The ways this server signs members in by themselves. A failed read offers the link alone. */
export type OwnSignInWays = {
  password: boolean;
  passkey: boolean;
  passwordReset: boolean;
  /** The identity providers a workspace administrator connected, each with a button of its own. */
  providers: SignInProviderOption[];
};

/** A connected provider on the sign-in page: Google, or one named by the administrator who connected it. */
export type SignInProviderOption = { kind: "google" | "oidc"; label: string | null };

/** What the sign-in page offers when the server did not say: the link alone. */
export const NO_OWN_SIGN_IN_WAYS: OwnSignInWays = { password: false, passkey: false, passwordReset: false, providers: [] };

function isProviderOption(value: unknown): value is SignInProviderOption {
  return isRecord(value) && (value.kind === "google" || value.kind === "oidc")
    && (value.label === null || typeof value.label === "string");
}

export async function loadOwnSignInWays(signal?: AbortSignal): Promise<OwnSignInWays> {
  const response = await fetch("/api/sign-in", { signal, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  const options: unknown = await response.json();
  return {
    password: isRecord(options) && options.password === true,
    passkey: isRecord(options) && options.passkey === true,
    passwordReset: isRecord(options) && options.passwordReset === true,
    providers: isRecord(options) && Array.isArray(options.providers) ? options.providers.filter(isProviderOption) : [],
  };
}

/** The ways this server signs members in by themselves, for a signed-in member's settings. */
export function ownSignInWaysQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ["own-sign-in-ways", ...sessionScopeKey(access)] as const,
    queryFn: ({ signal }) => loadOwnSignInWays(signal),
    retry: false,
    staleTime: STALE_TIME.standard,
  });
}

/**
 * Starts a sign-in at a connected provider and sends the browser to it. The provider sends the browser back to the
 * server, which opens the session or returns to this page with the reason. The promise settles only on a refusal.
 */
export async function signInWithProvider(kind: SignInProviderOption["kind"], returnTo?: string): Promise<never> {
  const response = await post("/api/sign-in/provider", { kind, ...(returnTo ? { returnTo } : {}) });
  if (!response.ok) throw new ApiError(response.status, await readErrorCode(response));
  const answer: unknown = await response.json();
  const url = isRecord(answer) && typeof answer.url === "string" ? new URL(answer.url) : undefined;
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:")) throw new Error("Invalid sign-in address");
  window.location.assign(url);
  return new Promise<never>(() => undefined);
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

/**
 * Asks for a reset link at the email a member signs in with. The server answers the same whether a member has the
 * email or not, so the page never says which.
 */
export async function requestPasswordReset(input: components["schemas"]["PasswordResetRequest"]): Promise<void> {
  const response = await post("/api/sign-in/reset", input);
  if (!response.ok) throw new ApiError(response.status, await readErrorCode(response));
}

/** A reset link with the member's second step sets the new password and opens the session. */
export async function resetPassword(input: components["schemas"]["PasswordReset"]): Promise<void> {
  const response = await post("/api/sign-in/reset/password", input);
  if (!response.ok) {
    await noteSessionRefusal(response.clone());
    throw new ApiError(response.status, await readErrorCode(response));
  }
  clearAccessEnded();
}

export type AccountSignIn = Omit<components["schemas"]["AccountSignIn"], "access" | "passkeys"> & { passkeys: Passkey[] };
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
  const { offered, email, password, canReplace, passkeysOffered, canAddPasskey } = payload;
  if (typeof offered !== "boolean" || typeof canReplace !== "boolean"
    || typeof passkeysOffered !== "boolean" || typeof canAddPasskey !== "boolean"
    || (email !== null && email !== undefined && typeof email !== "string")
    || (password !== null && password !== undefined
      && (!isRecord(password) || typeof password.changedAt !== "string" || typeof password.recoveryCodesLeft !== "number"))) {
    throw new Error("Invalid account sign-in");
  }
  return {
    offered,
    companySignIn: payload.companySignIn === true,
    canReplace,
    passkeysOffered,
    canAddPasskey,
    passkeys: decodePasskeys(payload.passkeys),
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
    staleTime: STALE_TIME.short,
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
