import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type RipplingConnection = components["schemas"]["RipplingConnection"];
export type RipplingRun = components["schemas"]["RipplingRun"];
export type RipplingDevice = components["schemas"]["RipplingDeviceResult"];
export type RipplingSchedule = components["schemas"]["RipplingSchedule"];
export type HrPerson = components["schemas"]["HrPerson"];
export type RipplingJoinersAndLeavers = components["schemas"]["RipplingJoinersAndLeavers"];

export const RIPPLING_PATH = "/api/connectors/rippling";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["token_unreadable", "token_refused"]);
const platforms = new Set(["MACOS", "WINDOWS", "IOS", "IPADOS"]);
const standings = new Set([
  "encrypted", "not_encrypted", "encryption_unknown", "sync_stale", "management_unknown", "lifecycle_unknown",
  "platform_unknown", "not_decided", "out_of_scope",
]);
const coverages = new Set(["complete", "partial", "unknown"]);
const personStatuses = new Set(["active", "not_started", "leaver", "other"]);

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

function isNullableDay(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isDevice(value: unknown): value is RipplingDevice {
  return isRecord(value) && typeof value.deviceId === "string" && isNullableString(value.serialNumber)
    && isNullableString(value.platform) && isNullableString(value.workerEmail)
    && isNullableTime(value.lastMdmSyncAt) && isNullableTime(value.lastCheckinAt)
    && typeof value.standing === "string" && standings.has(value.standing);
}

function isRun(value: unknown): value is RipplingRun {
  if (!isRecord(value) || !isTime(value.startedAt) || !isTime(value.finishedAt)
    || (value.trigger !== "manual" && value.trigger !== "scheduled")
    || typeof value.outcome !== "string" || !outcomes.has(value.outcome)
    || !(value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    || typeof value.checkId !== "string" || !isRecord(value.assessment)) return false;
  const { assessment } = value;
  return typeof assessment.outcome === "string" && outcomes.has(assessment.outcome)
    && typeof assessment.coverage === "string" && coverages.has(assessment.coverage)
    && isCoverageReasons(assessment.coverageReasons) && isStrings(assessment.missingParameters)
    && isCount(assessment.inScope) && isCount(assessment.encrypted) && isCount(assessment.notEncrypted)
    && isCount(assessment.undecided)
    && Array.isArray(assessment.devices) && assessment.devices.every(isDevice);
}

function isPerson(value: unknown): value is HrPerson {
  return isRecord(value) && typeof value.id === "string"
    && typeof value.status === "string" && personStatuses.has(value.status)
    && typeof value.sourceStatus === "string"
    && isNullableDay(value.startDate) && isNullableDay(value.endDate)
    && isNullableString(value.workEmail) && isNullableString(value.managerId)
    && isNullableString(value.department) && isNullableString(value.title);
}

function isSchedule(value: unknown): value is RipplingSchedule | null {
  return value === null || (isRecord(value) && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number" && Number.isInteger(value.intervalHours) && value.intervalHours > 0);
}

function isParameters(value: unknown): boolean {
  return isRecord(value)
    && (value.platforms === null || (Array.isArray(value.platforms)
      && value.platforms.every((platform) => typeof platform === "string" && platforms.has(platform))))
    && (value.maxDaysSinceMdmSync === null || isCount(value.maxDaysSinceMdmSync));
}

function decodeConnection(payload: unknown): RipplingConnection {
  if (!isRecord(payload) || typeof payload.configured !== "boolean" || typeof payload.running !== "boolean"
    || typeof payload.disconnected !== "boolean"
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || !isSchedule(payload.schedule) || !isNullableTime(payload.nextRunAt)
    || !Array.isArray(payload.scopes) || !payload.scopes.every((scope) => isRecord(scope)
      && typeof scope.scope === "string" && typeof scope.purpose === "string"
      && (scope.granted === null || typeof scope.granted === "boolean"))
    || !isParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
    || !(payload.roster === null || (isRecord(payload.roster) && isTime(payload.roster.asOf)
      && typeof payload.roster.complete === "boolean"
      && Array.isArray(payload.roster.people) && payload.roster.people.every(isPerson)))) {
    throw new Error("Invalid Rippling connection");
  }
  return payload as unknown as RipplingConnection;
}

function decodeJoinersAndLeavers(payload: unknown): RipplingJoinersAndLeavers {
  if (!isRecord(payload) || !Array.isArray(payload.joiners) || !payload.joiners.every(isPerson)
    || !Array.isArray(payload.leavers) || !payload.leavers.every(isPerson)) {
    throw new Error("Invalid joiners and leavers");
  }
  return payload as unknown as RipplingJoinersAndLeavers;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadRipplingConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<RipplingConnection> {
  return decodeConnection(await requestControlPayload(RIPPLING_PATH, access, { signal }));
}

/** The people whose start or end date falls from `from` to `to`, both days included. */
export async function loadRipplingJoinersAndLeavers(
  access: WorkspaceAccess,
  from: string,
  to: string,
  signal: AbortSignal,
): Promise<RipplingJoinersAndLeavers> {
  const query = new URLSearchParams({ from, to });
  return decodeJoinersAndLeavers(await requestControlPayload(`${RIPPLING_PATH}/joiners-and-leavers?${query}`, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runRipplingCheck(access: WorkspaceAccess): Promise<RipplingConnection> {
  return decodeConnection(await post(access, `${RIPPLING_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleRipplingCheck(access: WorkspaceAccess, intervalHours: number, enabled: boolean): Promise<RipplingConnection> {
  return decodeConnection(await post(access, `${RIPPLING_PATH}/schedule`, { intervalHours, enabled }));
}
