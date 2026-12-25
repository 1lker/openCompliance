import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isRecord } from "../shared/decoders";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

const path = "/api/workspace/saml";
type Endpoint = paths[typeof path];
export type SamlSettings = Endpoint["get"]["responses"][200]["content"]["application/json"];
export const samlKey = (access: WorkspaceAccess) => ["workspace-saml", ...sessionScopeKey(access)] as const;

async function settings(access: WorkspaceAccess, options: RequestInit): Promise<SamlSettings> {
  const data = await requestControlPayload(path, access, options);
  const connection = data.connection;
  if (typeof data.entityId !== "string" || typeof data.acsUrl !== "string"
    || !Array.isArray(data.administrators) || !data.administrators.every((a) => isRecord(a) && typeof a.memberId === "string")
    || (connection !== null && (!isRecord(connection) || !Array.isArray(connection.domains)
      || !connection.domains.every((domain) => typeof domain === "string")
      || typeof connection.enforced !== "boolean" || typeof connection.allowIdpInitiated !== "boolean"
      || typeof connection.emailAttribute !== "string" || typeof connection.nameAttribute !== "string"
      || typeof connection.recoveryMember !== "string" || typeof connection.issuer !== "string"
      || typeof connection.revision !== "string"))) {
    throw new Error("Invalid SAML settings");
  }
  return data as SamlSettings;
}

export function readSaml(access: WorkspaceAccess, signal: AbortSignal) {
  return settings(access, { signal: withRequestTimeout(signal) });
}

export function saveSaml(access: WorkspaceAccess, input: components["schemas"]["SamlUpdate"]) {
  return settings(access, {
    method: "PUT", signal: withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS),
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(input),
  });
}

export function deleteSaml(access: WorkspaceAccess, input: components["schemas"]["DeleteSaml"]) {
  return settings(access, {
    method: "DELETE", signal: withRequestTimeout(),
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(input),
  });
}

/** Why a connection test came back without finishing. */
const SAML_TEST_RETURNS = ["not_finished", "too_many_attempts", "server_busy"] as const;

/** The reason in the fragment a connection test comes back with when it did not finish. */
export function samlTestReturn(hash: string): typeof SAML_TEST_RETURNS[number] | undefined {
  return SAML_TEST_RETURNS.find((reason) => hash === `#saml-test=${reason}`);
}

export async function testSaml(access: WorkspaceAccess) {
  const { location } = await requestControlPayload("/api/workspace/saml/test", access, {
    method: "POST", signal: withRequestTimeout(),
  });
  if (typeof location !== "string" || new URL(location).protocol !== "https:") throw new Error("Invalid sign-in address");
  window.location.assign(location);
}
