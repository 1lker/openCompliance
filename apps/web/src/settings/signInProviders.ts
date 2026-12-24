import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isRecord } from "../shared/decoders";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

const path = "/api/workspace/sign-in-providers";
type Endpoint = paths[typeof path];
export type SignInProviderSettings = Endpoint["get"]["responses"][200]["content"]["application/json"];
export type SignInProvider = components["schemas"]["SignInProviderView"];
export type SignInProviderKind = components["schemas"]["SignInProviderKind"];
export type SignInProviderUpdate = components["schemas"]["SignInProviderUpdate"];

export const signInProvidersKey = (access: WorkspaceAccess) =>
  ["workspace-sign-in-providers", ...sessionScopeKey(access)] as const;

function isProvider(value: unknown): value is SignInProvider {
  return isRecord(value) && (value.kind === "google" || value.kind === "oidc") && typeof value.issuer === "string"
    && typeof value.clientId === "string" && (value.label === null || typeof value.label === "string")
    && typeof value.updatedAt === "string";
}

async function settings(path: string, access: WorkspaceAccess, options: RequestInit): Promise<SignInProviderSettings> {
  const data = await requestControlPayload(path, access, options);
  if (!isRecord(data) || typeof data.offered !== "boolean" || typeof data.sealsSecrets !== "boolean"
    || typeof data.redirectUrl !== "string"
    || !Array.isArray(data.providers) || !data.providers.every(isProvider)) {
    throw new Error("Invalid sign-in provider settings");
  }
  return data as SignInProviderSettings;
}

export function readSignInProviders(access: WorkspaceAccess, signal: AbortSignal) {
  return settings(path, access, { signal: withRequestTimeout(signal) });
}

/** The server reads the provider at its issuer before it saves, so this takes as long as the provider does. */
export function saveSignInProvider(access: WorkspaceAccess, input: SignInProviderUpdate) {
  return settings(path, access, {
    method: "PUT", signal: withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS),
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(input),
  });
}

export function removeSignInProvider(access: WorkspaceAccess, kind: SignInProviderKind) {
  return settings(`${path}/${kind}`, access, { method: "DELETE", signal: withRequestTimeout() });
}
