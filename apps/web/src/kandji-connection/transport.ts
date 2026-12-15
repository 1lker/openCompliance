import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";

export type KandjiConnection = components["schemas"]["KandjiConnection"];
export type KandjiRun = components["schemas"]["KandjiRun"];
export type KandjiSchedule = components["schemas"]["KandjiSchedule"];
export type KandjiPermission = components["schemas"]["KandjiPermission"];
export type KandjiFileVaultParameters = components["schemas"]["KandjiFileVaultParameters"];
export type KandjiFileVaultAssessment = components["schemas"]["KandjiFileVaultAssessment"];
export type KandjiFileVaultComputer = components["schemas"]["KandjiFileVaultComputerResult"];
export type KandjiFileVaultStanding = components["schemas"]["KandjiFileVaultStanding"];
export type KandjiRunFailure = components["schemas"]["KandjiRunFailure"];

export const KANDJI_PATH = "/api/connectors/kandji";
export const FILEVAULT_RULE_ID = "kandji.filevault-enabled";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable", "token_refused", "unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const filevaultStandings = new Set<string>([
  "encrypted",
  "not_encrypted",
  "key_not_escrowed",
  "missing_encryption_report",
  "missing_from_roster",
  "missing_serial",
  "checkin_stale",
  "state_unknown",
  "platform_unknown",
  "management_unknown",
  "not_decided",
  "out_of_scope",
]);

function isOutcome(value: unknown): value is KandjiRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isNullableOutcome(value: unknown): value is KandjiRun["outcome"] | null {
  return value === null || isOutcome(value);
}

function isPermission(value: unknown): value is KandjiPermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is KandjiSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isFileVaultParameters(value: unknown): value is KandjiFileVaultParameters {
  return isRecord(value)
    && isStringArray(value.excludedBlueprintIds)
    && (value.maxDaysSinceLastCheckin === null || isNonNegativeSafeInteger(value.maxDaysSinceLastCheckin));
}

function isFileVaultComputer(value: unknown): value is KandjiFileVaultComputer {
  return isRecord(value)
    && typeof value.deviceId === "string"
    && isNullableString(value.serialNumber)
    && isNullableString(value.name)
    && isNullableString(value.deviceFamily)
    && isNullableString(value.osVersion)
    && isNullableString(value.userEmail)
    && isNullableString(value.blueprintId)
    && isNullableString(value.blueprintName)
    && isNullableBoolean(value.filevaultEnabled)
    && isNullableBoolean(value.keyEscrowed)
    && isNullableString(value.keyType)
    && isNullableTimestamp(value.lastCheckin)
    && typeof value.standing === "string" && filevaultStandings.has(value.standing)
    && isNullableOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isFileVaultAssessment(value: unknown): value is KandjiFileVaultAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.encrypted)
    && isNonNegativeSafeInteger(value.notEncrypted)
    && isNonNegativeSafeInteger(value.keyNotEscrowed)
    && isNonNegativeSafeInteger(value.missingEncryptionReport)
    && isNonNegativeSafeInteger(value.missingFromRoster)
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.computers) && value.computers.every(isFileVaultComputer);
}

function isRun(value: unknown): value is KandjiRun {
  return isRecord(value)
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isFileVaultAssessment(value.filevault);
}

function decodeConnection(payload: unknown): KandjiConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.apiHost)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || !isNullableString(payload.healthReason)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !isFileVaultParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Kandji (Iru) connection");
  }
  return payload as unknown as KandjiConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadKandjiConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<KandjiConnection> {
  return decodeConnection(await requestControlPayload(KANDJI_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runKandjiCheck(access: WorkspaceAccess): Promise<KandjiConnection> {
  return decodeConnection(await post(access, `${KANDJI_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleKandjiCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<KandjiConnection> {
  return decodeConnection(await post(access, `${KANDJI_PATH}/schedule`, { intervalHours, enabled }));
}
