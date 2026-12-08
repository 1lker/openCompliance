import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type MongodbAtlasConnection = components["schemas"]["MongodbAtlasConnection"];
export type MongodbAtlasConnectionDetails = components["schemas"]["MongodbAtlasConnectionDetails"];
export type MongodbAtlasConnectRequest = components["schemas"]["MongodbAtlasConnectRequest"];
export type MongodbAtlasParameters = components["schemas"]["MongodbAtlasParameters"];
export type MongodbAtlasPermissionPurpose = components["schemas"]["MongodbAtlasPermissionPurpose"];
export type MongodbAtlasRuleAssessment = components["schemas"]["MongodbAtlasRuleAssessment"];
export type MongodbAtlasRuleOutcome = components["schemas"]["MongodbAtlasRuleOutcome"];
export type MongodbAtlasRun = components["schemas"]["MongodbAtlasRun"];
export type MongodbAtlasRunFailure = components["schemas"]["MongodbAtlasRunFailure"];
export type MongodbAtlasSchedule = components["schemas"]["MongodbAtlasSchedule"];
export type MongodbAtlasTestResult = components["schemas"]["MongodbAtlasTestResult"];

export const MONGODB_ATLAS_PATH = "/api/connectors/mongodb-atlas";

const healthStates: ReadonlySet<string> = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes: ReadonlySet<string> = new Set(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const failures: ReadonlySet<string> = new Set(["token_unreadable", "token_refused", "no_scope", "unavailable"]);
const coverages: ReadonlySet<string> = new Set(["complete", "partial", "unknown"]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isPermission(value: unknown): value is MongodbAtlasPermissionPurpose {
  return isRecord(value) && typeof value.roleName === "string" && typeof value.purpose === "string";
}

function isSchedule(value: unknown): value is MongodbAtlasSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isConnectionDetails(value: unknown): value is MongodbAtlasConnectionDetails | null {
  return value === null || (
    isRecord(value)
    && typeof value.orgId === "string"
    && typeof value.orgName === "string"
    && typeof value.clientId === "string"
    && typeof value.secretReference === "string"
    && isRecord(value.parameters)
    && isTime(value.connectedAt)
    && isPersonRef(value.connectedBy)
  );
}

function isTestResult(value: unknown): value is MongodbAtlasTestResult {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.checkId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.description === "string";
}

function isAssessment(value: unknown): value is MongodbAtlasRuleAssessment {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && typeof value.summary === "string";
}

function isRun(value: unknown): value is MongodbAtlasRun {
  if (
    !isRecord(value)
    || (value.trigger !== "manual" && value.trigger !== "scheduled")
    || !isTime(value.startedAt)
    || !isTime(value.finishedAt)
    || typeof value.complete !== "boolean"
    || !(value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    || !Array.isArray(value.checks) || !value.checks.every(isTestResult)
    || !isRecord(value.receipt)
  ) {
    return false;
  }
  const { inputs, assessments } = value.receipt;
  return isRecord(inputs) && Array.isArray(assessments) && assessments.every(isAssessment);
}

function decodeConnection(payload: unknown): MongodbAtlasConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.defaultOrgId)
    || typeof payload.hasSecretFile !== "boolean"
    || typeof payload.secretReference !== "string"
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isConnectionDetails(payload.connection)
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid MongoDB Atlas connection");
  }
  return payload as unknown as MongodbAtlasConnection;
}

function post(access: WorkspaceAccess, path: string, body?: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
}

export async function loadMongodbAtlasConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<MongodbAtlasConnection> {
  return decodeConnection(await requestControlPayload(MONGODB_ATLAS_PATH, access, { signal }));
}

/**
 * Verifies the read-only OAuth 2.0 Service Account against MongoDB Atlas and stores the connection.
 * The client secret is read exclusively from the server's secret file and never sent in HTTP bodies.
 */
export async function connectMongodbAtlas(
  access: WorkspaceAccess,
  request: MongodbAtlasConnectRequest,
): Promise<MongodbAtlasConnection> {
  const payload: MongodbAtlasConnectRequest = {};
  if (request.orgId !== undefined && request.orgId !== null) payload.orgId = request.orgId;
  if (request.clientId !== undefined && request.clientId !== null) payload.clientId = request.clientId;
  if (request.parameters !== undefined && request.parameters !== null) payload.parameters = request.parameters;
  return decodeConnection(await post(access, `${MONGODB_ATLAS_PATH}/connect`, payload));
}

/** Verifies the stored Service Account credentials against the connected organization. */
export async function verifyMongodbAtlasConnection(access: WorkspaceAccess): Promise<MongodbAtlasConnection> {
  return decodeConnection(await post(access, `${MONGODB_ATLAS_PATH}/verify`));
}

/** Runs all 25 MongoDB Atlas compliance checks now and records results with an offline-replayable receipt. */
export async function runMongodbAtlasTests(access: WorkspaceAccess): Promise<MongodbAtlasConnection> {
  return decodeConnection(await post(access, `${MONGODB_ATLAS_PATH}/runs`));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleMongodbAtlasTests(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<MongodbAtlasConnection> {
  return decodeConnection(await post(access, `${MONGODB_ATLAS_PATH}/schedule`, { intervalHours, enabled }));
}

/** Deletes the sealed connection credentials, disables the schedule, and marks inventory disconnected. */
export async function disconnectMongodbAtlas(access: WorkspaceAccess): Promise<MongodbAtlasConnection> {
  return decodeConnection(await post(access, `${MONGODB_ATLAS_PATH}/disconnect`));
}
