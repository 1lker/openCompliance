import type { WorkspaceAccess } from "../api";
import { clearAccessEnded, noteSessionRefusal } from "../access-ended/accessEnded";
import { requestWorkspaceRoleResponse } from "../controls/transport";
import { ApiError, readErrorCode } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { createSignInThrottledError } from "../workspace-session/signInError";

/** The most passkeys the server keeps for one member (`passkey_limit_reached` above it). */
export const PASSKEY_LIMIT = 10;

/** How long after signing in the server lets a member with a password or a passkey add or remove a passkey. */
export const PASSKEY_CHANGE_MINUTES = 10;

export type Passkey = { id: string; name: string; createdAt: string; lastUsedAt: string | null };

/** Whether this browser can make and use passkeys at all. */
export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function"
    && typeof navigator.credentials?.create === "function" && typeof navigator.credentials.get === "function";
}

/** The member closed the device's prompt, it timed out, or the device holds no passkey for this site: nothing was refused. */
export class PasskeyDismissed extends Error {}

/** The device already holds a passkey of this account, so it makes no second one. */
export class PasskeyAlreadyOnDevice extends Error {}

function bytes(text: unknown): Uint8Array<ArrayBuffer> {
  if (typeof text !== "string") throw new Error("Invalid passkey options");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let index = 0; index < binary.length; index += 1) out[index] = binary.charCodeAt(index);
  return out;
}

function text(buffer: ArrayBuffer | null): string | undefined {
  if (!buffer) return undefined;
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The server names passkeys by ID in base64url; the browser wants the bytes. */
function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.filter(isRecord).map((entry) => ({ type: "public-key", id: bytes(entry.id) }));
}

function publicKeyOf(payload: unknown): Record<string, unknown> {
  if (!isRecord(payload) || !isRecord(payload.publicKey)) throw new Error("Invalid passkey options");
  return payload.publicKey;
}

/** The device's prompt. A prompt the member closed is told apart from a device that refused. */
async function prompt<T>(ask: () => Promise<Credential | null>, read: (credential: PublicKeyCredential) => T): Promise<T> {
  let credential: Credential | null;
  try {
    credential = await ask();
  } catch (failure) {
    if (failure instanceof DOMException && failure.name === "InvalidStateError") throw new PasskeyAlreadyOnDevice();
    if (failure instanceof DOMException && (failure.name === "NotAllowedError" || failure.name === "AbortError")) {
      throw new PasskeyDismissed();
    }
    throw failure;
  }
  if (!(credential instanceof PublicKeyCredential)) throw new PasskeyDismissed();
  return read(credential);
}

/**
 * Asks the device to make a passkey. Only what the server checks is sent on: the new public key in its
 * attestation, and what the browser signed over. The device's transports and attachment are left out.
 */
function makePasskey(options: Record<string, unknown>): Promise<unknown> {
  if (!isRecord(options.user)) throw new Error("Invalid passkey options");
  const publicKey = {
    ...options,
    challenge: bytes(options.challenge),
    user: { ...options.user, id: bytes(options.user.id) },
    excludeCredentials: descriptors(options.excludeCredentials),
  } as unknown as PublicKeyCredentialCreationOptions;
  return prompt(() => navigator.credentials.create({ publicKey }), (credential) => {
    const response = credential.response as AuthenticatorAttestationResponse;
    return {
      id: credential.id,
      rawId: text(credential.rawId),
      type: credential.type,
      response: { attestationObject: text(response.attestationObject), clientDataJSON: text(response.clientDataJSON) },
    };
  });
}

/** Asks the device to sign in with a passkey it holds for this site. The server's options name none. */
function askForPasskey(options: Record<string, unknown>): Promise<unknown> {
  const publicKey = {
    ...options,
    challenge: bytes(options.challenge),
    allowCredentials: descriptors(options.allowCredentials),
  } as unknown as PublicKeyCredentialRequestOptions;
  return prompt(() => navigator.credentials.get({ publicKey }), (credential) => {
    const response = credential.response as AuthenticatorAssertionResponse;
    return {
      id: credential.id,
      rawId: text(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: text(response.authenticatorData),
        clientDataJSON: text(response.clientDataJSON),
        signature: text(response.signature),
        userHandle: text(response.userHandle),
      },
    };
  });
}

async function signedOut(path: string, body: unknown): Promise<Response> {
  const response = await fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    signal: withRequestTimeout(), cache: "no-store",
  });
  if (response.status === 429) {
    throw createSignInThrottledError(response.headers.get("Retry-After"), response.headers.get("Date"));
  }
  return response;
}

/**
 * Signs in with a passkey: the server's challenge, the device's prompt, then the signed answer, which opens the
 * session. No email is typed; the passkey names the member.
 */
export async function signInWithPasskey(): Promise<void> {
  const started = await signedOut("/api/sign-in/passkey", {});
  if (!started.ok) throw new ApiError(started.status, await readErrorCode(started));
  const credential = await askForPasskey(publicKeyOf(await started.json()));
  const response = await signedOut("/api/sign-in/passkey/finish", { credential });
  if (!response.ok) {
    // A reviewer whose audit access ended is told why, as after a link.
    await noteSessionRefusal(response.clone());
    throw new ApiError(response.status, await readErrorCode(response));
  }
  clearAccessEnded();
}

function decodePasskey(value: unknown): Passkey {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.name !== "string"
    || typeof value.createdAt !== "string"
    || (value.lastUsedAt !== null && value.lastUsedAt !== undefined && typeof value.lastUsedAt !== "string")) {
    throw new Error("Invalid passkey");
  }
  return {
    id: value.id, name: value.name, createdAt: value.createdAt,
    lastUsedAt: typeof value.lastUsedAt === "string" ? value.lastUsedAt : null,
  };
}

export function decodePasskeys(value: unknown): Passkey[] {
  if (!Array.isArray(value)) throw new Error("Invalid passkeys");
  return value.map(decodePasskey);
}

async function account(access: WorkspaceAccess, path: string, body: unknown) {
  const { payload } = await requestWorkspaceRoleResponse(path, access, access.role, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    signal: withRequestTimeout(),
  });
  return payload;
}

/** Adds a passkey to the member's own account: the server's challenge, the device's prompt, then the new key. */
export async function addPasskey(access: WorkspaceAccess, name: string): Promise<Passkey> {
  const credential = await makePasskey(publicKeyOf(await account(access, "/api/account/passkeys", {})));
  return decodePasskey((await account(access, "/api/account/passkeys/confirm", { name, credential })).passkey);
}

/** Removes one of the member's passkeys. The answer has no body, so only the status is read. */
export async function removePasskey(id: string): Promise<void> {
  const response = await fetch("/api/account/passkeys/remove", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }),
    signal: withRequestTimeout(), cache: "no-store",
  });
  if (!response.ok) throw new ApiError(response.status, await readErrorCode(response));
}

/** A first guess at a passkey's name: the kind of device this browser runs on. The member can type another. */
export function suggestedPasskeyName(): string {
  const agent = typeof navigator === "undefined" ? "" : navigator.userAgent;
  for (const [pattern, name] of [
    [/iPhone/, "iPhone"], [/iPad/, "iPad"], [/Android/, "Android"], [/Macintosh|Mac OS X/, "Mac"],
    [/Windows/, "Windows"], [/CrOS/, "Chromebook"], [/Linux/, "Linux"],
  ] as const) {
    if (pattern.test(agent)) return name;
  }
  return "";
}
