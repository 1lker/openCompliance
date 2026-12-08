import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type JamfProConnection = components["schemas"]["JamfProConnection"];
export type JamfProRun = components["schemas"]["JamfProRun"];
export type JamfProSchedule = components["schemas"]["JamfProSchedule"];
export type JamfProPrivilege = components["schemas"]["JamfProPrivilege"];
export type JamfProFileVaultParameters = components["schemas"]["JamfProFileVaultParameters"];
export type JamfProAntimalwareParameters = components["schemas"]["JamfProAntimalwareParameters"];
export type JamfProFileVaultAssessment = components["schemas"]["JamfProFileVaultAssessment"];
export type JamfProAntimalwareAssessment = components["schemas"]["JamfProAntimalwareAssessment"];
export type JamfProFileVaultComputer = components["schemas"]["JamfProFileVaultComputerResult"];
export type JamfProAntimalwareComputer = components["schemas"]["JamfProAntimalwareComputerResult"];
export type JamfProApplication = components["schemas"]["JamfProApplication"];

export const JAMF_PRO_PATH = "/api/connectors/jamf-pro";
export const FILEVAULT_RULE_ID = "jamf-pro.filevault-enabled";
export const ANTIMALWARE_RULE_ID = "jamf-pro.antimalware-installed";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable", "credentials_refused", "unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const filevaultStandings = new Set([
  "encrypted",
  "not_encrypted",
  "undecided_state",
  "state_unknown",
  "inventory_stale",
  "management_unknown",
  "not_decided",
  "out_of_scope",
]);
const antimalwareStandings = new Set([
  "installed",
  "missing",
  "applications_unknown",
  "inventory_stale",
  "management_unknown",
  "not_decided",
  "out_of_scope",
]);

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isNullableInt(value: unknown): value is number | null {
  return value === null || (typeof value === "number" && Number.isSafeInteger(value));
}

function isOutcome(value: unknown): value is JamfProRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isNullableOutcome(value: unknown): value is JamfProRun["outcome"] | null {
  return value === null || isOutcome(value);
}

function isApplication(value: unknown): value is JamfProApplication {
  return isRecord(value)
    && isNullableString(value.name)
    && isNullableString(value.bundleId)
    && isNullableString(value.version);
}

function isPrivilege(value: unknown): value is JamfProPrivilege {
  return isRecord(value)
    && typeof value.privilege === "string"
    && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function isSchedule(value: unknown): value is JamfProSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isFileVaultParameters(value: unknown): value is JamfProFileVaultParameters {
  return isRecord(value)
    && isStrings(value.excludedComputerGroupIds)
    && (value.maxDaysSinceInventoryReport === null || isCount(value.maxDaysSinceInventoryReport));
}

function isAntimalwareParameters(value: unknown): value is JamfProAntimalwareParameters {
  return isRecord(value)
    && isStrings(value.excludedComputerGroupIds)
    && (value.maxDaysSinceInventoryReport === null || isCount(value.maxDaysSinceInventoryReport))
    && (value.approvedApplications === null || isStrings(value.approvedApplications));
}

function isFileVaultComputer(value: unknown): value is JamfProFileVaultComputer {
  return isRecord(value)
    && typeof value.computerId === "string"
    && isNullableString(value.serialNumber)
    && isNullableString(value.name)
    && isNullableString(value.userEmail)
    && isNullableString(value.partitionName)
    && isNullableString(value.filevaultState)
    && isNullableInt(value.filevaultPercent)
    && isNullableString(value.encryptionConfigurationName)
    && isNullableTime(value.reportDate)
    && typeof value.standing === "string" && filevaultStandings.has(value.standing)
    && isNullableOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isAntimalwareComputer(value: unknown): value is JamfProAntimalwareComputer {
  return isRecord(value)
    && typeof value.computerId === "string"
    && isNullableString(value.serialNumber)
    && isNullableString(value.name)
    && isNullableString(value.userEmail)
    && isNullableTime(value.reportDate)
    && (value.matchedApplication === null || isApplication(value.matchedApplication))
    && typeof value.standing === "string" && antimalwareStandings.has(value.standing)
    && isNullableOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isFileVaultAssessment(value: unknown): value is JamfProFileVaultAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isCount(value.inScope)
    && isCount(value.encrypted)
    && isCount(value.notEncrypted)
    && isCount(value.undecided)
    && Array.isArray(value.computers) && value.computers.every(isFileVaultComputer);
}

function isAntimalwareAssessment(value: unknown): value is JamfProAntimalwareAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isCount(value.inScope)
    && isCount(value.installed)
    && isCount(value.missing)
    && isCount(value.undecided)
    && Array.isArray(value.computers) && value.computers.every(isAntimalwareComputer);
}

function isRun(value: unknown): value is JamfProRun {
  return isRecord(value)
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isFileVaultAssessment(value.filevault)
    && isAntimalwareAssessment(value.antimalware);
}

function decodeConnection(payload: unknown): JamfProConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.serverHost)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || !isNullableString(payload.healthReason)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.privileges) || !payload.privileges.every(isPrivilege)
    || !isFileVaultParameters(payload.filevaultParameters)
    || !isAntimalwareParameters(payload.antimalwareParameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Jamf Pro connection");
  }
  return payload as unknown as JamfProConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadJamfProConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<JamfProConnection> {
  return decodeConnection(await requestControlPayload(JAMF_PRO_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runJamfProCheck(access: WorkspaceAccess): Promise<JamfProConnection> {
  return decodeConnection(await post(access, `${JAMF_PRO_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleJamfProCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<JamfProConnection> {
  return decodeConnection(await post(access, `${JAMF_PRO_PATH}/schedule`, { intervalHours, enabled }));
}
