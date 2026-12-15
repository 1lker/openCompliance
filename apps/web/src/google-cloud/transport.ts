import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNullableString, isOneOf, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type GoogleCloudConnection = components["schemas"]["GoogleCloudConnection"];
export type GoogleCloudCredentialSource = components["schemas"]["GoogleCloudCredentialSource"];
export type GoogleCloudProject = components["schemas"]["GoogleCloudProject"];
export type GoogleCloudTestResult = components["schemas"]["GoogleCloudTestResult"];
export type GoogleCloudVerification = components["schemas"]["GoogleCloudVerification"];
export type GoogleCloudSchedule = components["schemas"]["GoogleCloudSchedule"];

export const GOOGLE_CLOUD_PATH = "/api/connectors/google-cloud";

const CREDENTIAL_SOURCES: readonly GoogleCloudCredentialSource[] = [
  "application_default",
  "host_identity",
  "key_file",
];

function isConnection(value: Record<string, unknown>): value is GoogleCloudConnection & Record<string, unknown> {
  return typeof value.configured === "boolean" && typeof value.disconnected === "boolean" && Array.isArray(value.tests) && Array.isArray(value.scope)
    && Array.isArray(value.projects) && typeof value.health === "string"
    && isNullableString(value.serviceAccount)
    && (value.credentialSource === null || isOneOf(CREDENTIAL_SOURCES, value.credentialSource))
    && value.projects.every((project) => isRecord(project) && typeof project.projectId === "string"
      && typeof project.projectName === "string" && Array.isArray(project.tests));
}

export async function readConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<GoogleCloudConnection> {
  const payload = await requestControlPayload(GOOGLE_CLOUD_PATH, access, { signal: withRequestTimeout(signal) });
  if (!isConnection(payload)) throw new Error("Invalid Google Cloud connection");
  return payload;
}

export async function verifyConnection(access: WorkspaceAccess): Promise<GoogleCloudVerification> {
  const payload = await requestControlPayload(`${GOOGLE_CLOUD_PATH}/verify`, access, { method: "POST" });
  if (typeof payload.credential !== "string" || !Array.isArray(payload.projects)) {
    throw new Error("Invalid Google Cloud verification");
  }
  return payload as unknown as GoogleCloudVerification;
}

export async function runNow(access: WorkspaceAccess): Promise<void> {
  const payload = await requestControlPayload(`${GOOGLE_CLOUD_PATH}/runs`, access, { method: "POST" });
  if (typeof payload.runId !== "string") throw new Error("Invalid Google Cloud run");
}

/** Saves the workspace's schedule and returns the connection with it. */
export async function saveSchedule(
  access: WorkspaceAccess,
  schedule: { intervalHours: number; enabled: boolean },
): Promise<GoogleCloudConnection> {
  const payload = await requestControlPayload(`${GOOGLE_CLOUD_PATH}/schedule`, access, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(schedule),
  });
  if (!isConnection(payload)) throw new Error("Invalid Google Cloud connection");
  return payload;
}
