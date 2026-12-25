import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNullableString, isOneOf, isRecord, isStringArray, isTimestamp } from "../shared/decoders";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type GoogleCloudConnection = components["schemas"]["GoogleCloudConnection"];
export type GoogleCloudCredentialSource = components["schemas"]["GoogleCloudCredentialSource"];
export type GoogleCloudExclusion = components["schemas"]["GoogleCloudExclusion"];
export type GoogleCloudProject = components["schemas"]["GoogleCloudProject"];
export type GoogleCloudResource = components["schemas"]["GoogleCloudResource"];
export type GoogleCloudResources = components["schemas"]["GoogleCloudResources"];
export type GoogleCloudTestResult = components["schemas"]["GoogleCloudTestResult"];
export type GoogleCloudVerification = components["schemas"]["GoogleCloudVerification"];

export const GOOGLE_CLOUD_PATH = "/api/connectors/google-cloud";

const CREDENTIAL_SOURCES: readonly GoogleCloudCredentialSource[] = [
  "application_default",
  "host_identity",
  "key_file",
];

function isExclusion(value: unknown): value is GoogleCloudExclusion {
  return isRecord(value) && typeof value.resource === "string" && typeof value.name === "string"
    && typeof value.reason === "string" && isTimestamp(value.addedAt)
    && isRecord(value.addedBy) && typeof value.addedBy.id === "string" && typeof value.addedBy.displayName === "string"
    && isStringArray(value.projects);
}

function isResource(value: unknown): value is GoogleCloudResource {
  return isRecord(value) && typeof value.resource === "string" && typeof value.name === "string"
    && isStringArray(value.path) && typeof value.leftOut === "boolean";
}

function isConnection(value: Record<string, unknown>): value is GoogleCloudConnection & Record<string, unknown> {
  return typeof value.configured === "boolean" && typeof value.disconnected === "boolean" && Array.isArray(value.tests) && Array.isArray(value.scope)
    && Array.isArray(value.projects) && typeof value.health === "string"
    && isNullableString(value.serviceAccount)
    && (value.credentialSource === null || isOneOf(CREDENTIAL_SOURCES, value.credentialSource))
    && value.projects.every((project) => isRecord(project) && typeof project.projectId === "string"
      && typeof project.projectName === "string" && Array.isArray(project.tests))
    && Array.isArray(value.leftOut) && value.leftOut.every(isExclusion);
}

function decodeConnection(payload: Record<string, unknown>): GoogleCloudConnection {
  const connection = { ...payload, leftOut: payload.leftOut ?? [] };
  if (!isConnection(connection)) throw new Error("Invalid Google Cloud connection");
  return connection;
}

export async function readConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<GoogleCloudConnection> {
  const payload = await requestControlPayload(GOOGLE_CLOUD_PATH, access, { signal: withRequestTimeout(signal) });
  return decodeConnection(payload);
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
  return decodeConnection(payload);
}

/** Reads the projects and folders of the organization from Google; nothing is changed. */
export async function findResources(access: WorkspaceAccess, signal: AbortSignal): Promise<GoogleCloudResources> {
  const payload = await requestControlPayload(`${GOOGLE_CLOUD_PATH}/resources/find`, access, {
    method: "POST",
    signal: withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS),
  });
  if (typeof payload.complete !== "boolean" || !Array.isArray(payload.resources) || !payload.resources.every(isResource)) {
    throw new Error("Invalid Google Cloud resources");
  }
  return payload as unknown as GoogleCloudResources;
}

/** Leaves projects and folders out of the runs. The server asks Google for their names first. */
export async function leaveOut(
  access: WorkspaceAccess,
  exclusions: { resources: string[]; reason: string },
): Promise<GoogleCloudConnection> {
  return decodeConnection(await requestControlPayload(`${GOOGLE_CLOUD_PATH}/exclusions`, access, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(exclusions),
    signal: withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS),
  }));
}

/** Lets the runs read a project or folder again. */
export async function readAgain(access: WorkspaceAccess, resource: string): Promise<GoogleCloudConnection> {
  return decodeConnection(await requestControlPayload(`${GOOGLE_CLOUD_PATH}/exclusions/remove`, access, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ resource }),
    signal: withRequestTimeout(),
  }));
}
