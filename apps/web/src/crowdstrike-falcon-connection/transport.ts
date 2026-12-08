import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type CrowdstrikeFalconConnection = components["schemas"]["CrowdstrikeFalconConnection"];
export type CrowdstrikeFalconRun = components["schemas"]["CrowdstrikeFalconRun"];
export type CrowdstrikeFalconSchedule = components["schemas"]["CrowdstrikeFalconSchedule"];
export type CrowdstrikeFalconScope = components["schemas"]["CrowdstrikeFalconScope"];
export type CrowdstrikeFalconParameters = components["schemas"]["CrowdstrikeFalconParameters"];
export type CrowdstrikeFalconAssessment = components["schemas"]["CrowdstrikeFalconAssessment"];
export type CrowdstrikeFalconComputerResult = components["schemas"]["CrowdstrikeFalconComputerResult"];
export type CrowdstrikeFalconUnmatchedHost = components["schemas"]["CrowdstrikeFalconUnmatchedHost"];
export type CrowdstrikeFalconRunFailure = components["schemas"]["CrowdstrikeFalconRunFailure"];
export type CrowdstrikeFalconComputerStanding = components["schemas"]["CrowdstrikeFalconComputerStanding"];

export const CROWDSTRIKE_FALCON_PATH = "/api/connectors/crowdstrike-falcon";
export const SENSOR_COVERAGE_RULE_ID = "crowdstrike-falcon-sensor-coverage";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable", "token_refused", "rate_limited", "token_unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const platforms = new Set(["macos", "windows", "linux", "ios", "ipados", "android", "chromeos", "other"]);
const matchedByValues = new Set(["serial", "hostname"]);
const standings = new Set([
  "covered",
  "stale",
  "unmatched",
  "ambiguous",
  "last_seen_unknown",
  "no_match_key",
  "platform_unknown",
  "excluded",
  "out_of_scope",
  "not_decided",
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

function isNullableCount(value: unknown): value is number | null {
  return value === null || isCount(value);
}

function isOutcome(value: unknown): value is CrowdstrikeFalconRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isScope(value: unknown): value is CrowdstrikeFalconScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function isSchedule(value: unknown): value is CrowdstrikeFalconSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isParameters(value: unknown): value is CrowdstrikeFalconParameters {
  return isRecord(value)
    && isNullableCount(value.maxDaysSinceLastSeen)
    && isNullableCount(value.maxComputersWithoutSerial)
    && (value.excludedSerialNumbers === null || isStrings(value.excludedSerialNumbers));
}

function isComputerResult(value: unknown): value is CrowdstrikeFalconComputerResult {
  return isRecord(value)
    && typeof value.deviceId === "string"
    && isNullableString(value.serialNumber)
    && isNullableString(value.hostname)
    && typeof value.platform === "string" && platforms.has(value.platform)
    && isNullableString(value.matchedFalconDeviceId)
    && (value.matchedBy === null || (typeof value.matchedBy === "string" && matchedByValues.has(value.matchedBy)))
    && isNullableString(value.agentVersion)
    && isNullableTime(value.lastSeen)
    && typeof value.standing === "string" && standings.has(value.standing)
    && typeof value.reason === "string";
}

function isUnmatchedHost(value: unknown): value is CrowdstrikeFalconUnmatchedHost {
  return isRecord(value)
    && typeof value.deviceId === "string"
    && isNullableString(value.serialNumber)
    && isNullableString(value.hostname)
    && isNullableString(value.platformName)
    && isNullableString(value.agentVersion)
    && isNullableTime(value.lastSeen);
}

function isAssessment(value: unknown): value is CrowdstrikeFalconAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStrings(value.missingParameters)
    && isNullableString(value.rosterSource)
    && typeof value.rosterComplete === "boolean"
    && isCount(value.inScope)
    && isCount(value.covered)
    && isCount(value.stale)
    && isCount(value.unmatched)
    && isCount(value.undecided)
    && isCount(value.excluded)
    && isCount(value.withoutSerial)
    && Array.isArray(value.computers) && value.computers.every(isComputerResult)
    && isStrings(value.unmatchedComputers)
    && Array.isArray(value.unmatchedHosts) && value.unmatchedHosts.every(isUnmatchedHost);
}

function isRun(value: unknown): value is CrowdstrikeFalconRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment);
}

function decodeConnection(payload: unknown): CrowdstrikeFalconConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.baseUrl)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !isParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid CrowdStrike Falcon connection");
  }
  return payload as unknown as CrowdstrikeFalconConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadCrowdStrikeFalconConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<CrowdstrikeFalconConnection> {
  return decodeConnection(await requestControlPayload(CROWDSTRIKE_FALCON_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runCrowdStrikeFalconCheck(access: WorkspaceAccess): Promise<CrowdstrikeFalconConnection> {
  return decodeConnection(await post(access, `${CROWDSTRIKE_FALCON_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleCrowdStrikeFalconCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<CrowdstrikeFalconConnection> {
  return decodeConnection(await post(access, `${CROWDSTRIKE_FALCON_PATH}/schedule`, { intervalHours, enabled }));
}
