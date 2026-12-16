import { ApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type SamlSettings = {
  entityId: string;
  acsUrl: string;
  administrators: { memberId: string; displayName?: string }[];
  connection: null | {
    revision: string;
    issuer: string;
    domains: string[];
    emailAttribute: string;
    nameAttribute: string;
    recoveryMember: string;
    enforced: boolean;
    testedAt: string | null;
  };
};

async function send(path: string, method: string, data?: unknown, signal?: AbortSignal) {
  const response = await fetch(path, {
    method, signal: withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS), cache: "no-store",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!response.ok) throw new ApiError(response.status);
  if (response.status === 204) return null;
  const payload: unknown = await response.json();
  return payload;
}

export async function readSaml(signal: AbortSignal): Promise<SamlSettings> {
  const data = await send("/api/workspace/saml", "GET", undefined, signal);
  if (!isRecord(data) || typeof data.entityId !== "string" || typeof data.acsUrl !== "string"
    || !Array.isArray(data.administrators) || (data.connection !== null && (!isRecord(data.connection)
      || !Array.isArray(data.connection.domains) || typeof data.connection.revision !== "string"))) {
    throw new Error("Invalid SAML settings");
  }
  return data as SamlSettings;
}

export async function saveSaml(input: {
  revision?: string; metadataUrl?: string; metadataXml?: string; domains: string[];
  emailAttribute: string; nameAttribute: string; recoveryMember: string; enforced: boolean;
}) {
  await send("/api/workspace/saml", "PUT", input);
}

export async function startSaml(input?: { workspaceId: string; returnTo?: string }) {
  const target = await send(input ? "/api/saml/start" : "/api/workspace/saml/test", "POST", input);
  if (typeof target !== "string" || new URL(target).protocol !== "https:") throw new Error("Invalid sign-in address");
  window.location.assign(target);
}
