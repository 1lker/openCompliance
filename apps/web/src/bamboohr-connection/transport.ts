import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isTimestamp,
} from "../shared/decoders";

export type BamboohrConnection = components["schemas"]["BamboohrConnection"];
export type BamboohrRun = components["schemas"]["BamboohrRun"];
export type BamboohrSchedule = components["schemas"]["BamboohrSchedule"];
export type BamboohrScope = components["schemas"]["BamboohrScope"];
export type BamboohrAssessment = components["schemas"]["BamboohrAssessment"];
export type BamboohrPersonResult = components["schemas"]["BamboohrPersonResult"];
export type BamboohrMissingField = components["schemas"]["BamboohrMissingField"];
export type BamboohrRunFailure = components["schemas"]["BamboohrRunFailure"];
export type BamboohrCredentialSource = components["schemas"]["BamboohrCredentialSource"];
export type BamboohrJoinersAndLeavers = components["schemas"]["BamboohrJoinersAndLeavers"];
export type HrPerson = components["schemas"]["HrPerson"];

export const BAMBOOHR_PATH = "/api/connectors/bamboohr";
export const ROSTER_COMPLETE_RULE_ID = "bamboohr.roster-complete";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["credential_unreadable", "credential_refused"]);
const credentialSources = new Set(["api_key", "access_token"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const personStatuses = new Set(["active", "not_started", "leaver", "other"]);
const missingFields = new Set(["status", "start_date", "work_email"]);

function isNullableDay(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function isOutcome(value: unknown): value is BamboohrRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isScope(value: unknown): value is BamboohrScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is BamboohrSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isPerson(value: unknown): value is HrPerson {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.status === "string" && personStatuses.has(value.status)
    && typeof value.sourceStatus === "string"
    && isNullableDay(value.startDate)
    && isNullableDay(value.endDate)
    && isNullableString(value.workEmail)
    && isNullableString(value.managerId)
    && isNullableString(value.department)
    && isNullableString(value.title);
}

function isPersonResult(value: unknown): value is BamboohrPersonResult {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.status === "string" && personStatuses.has(value.status)
    && typeof value.sourceStatus === "string"
    && isNullableDay(value.startDate)
    && isNullableDay(value.endDate)
    && isNullableString(value.workEmail)
    && Array.isArray(value.missingFields)
    && value.missingFields.every((field) => typeof field === "string" && missingFields.has(field));
}

function isAssessment(value: unknown): value is BamboohrAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && typeof value.rosterComplete === "boolean"
    && isNonNegativeSafeInteger(value.totalPeople)
    && isNonNegativeSafeInteger(value.active)
    && isNonNegativeSafeInteger(value.leavers)
    && isNonNegativeSafeInteger(value.notStarted)
    && isNonNegativeSafeInteger(value.other)
    && isNonNegativeSafeInteger(value.peopleWithMissingFields)
    && isNonNegativeSafeInteger(value.leaversWithoutEndDate)
    && Array.isArray(value.people) && value.people.every(isPersonResult);
}

function isRun(value: unknown): value is BamboohrRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment);
}

function decodeConnection(payload: unknown): BamboohrConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.subdomain)
    || !(payload.credentialSource === null
      || (typeof payload.credentialSource === "string" && credentialSources.has(payload.credentialSource)))
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !(payload.latestRun === null || isRun(payload.latestRun))
    || !(payload.roster === null || (
      isRecord(payload.roster)
      && isTimestamp(payload.roster.asOf)
      && typeof payload.roster.complete === "boolean"
      && Array.isArray(payload.roster.people) && payload.roster.people.every(isPerson)
    ))
  ) {
    throw new Error("Invalid BambooHR connection");
  }
  return payload as unknown as BamboohrConnection;
}

function decodeJoinersAndLeavers(payload: unknown): BamboohrJoinersAndLeavers {
  if (
    !isRecord(payload)
    || !Array.isArray(payload.joiners) || !payload.joiners.every(isPerson)
    || !Array.isArray(payload.leavers) || !payload.leavers.every(isPerson)
  ) {
    throw new Error("Invalid BambooHR joiners and leavers");
  }
  return payload as unknown as BamboohrJoinersAndLeavers;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadBamboohrConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<BamboohrConnection> {
  return decodeConnection(await requestControlPayload(BAMBOOHR_PATH, access, { signal }));
}

/** People whose start or end date falls from `from` to `to`, both days included. */
export async function loadBamboohrJoinersAndLeavers(
  access: WorkspaceAccess,
  from: string,
  to: string,
  signal: AbortSignal,
): Promise<BamboohrJoinersAndLeavers> {
  const query = new URLSearchParams({ from, to });
  return decodeJoinersAndLeavers(
    await requestControlPayload(`${BAMBOOHR_PATH}/joiners-and-leavers?${query}`, access, { signal }),
  );
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runBamboohrCheck(access: WorkspaceAccess): Promise<BamboohrConnection> {
  return decodeConnection(await post(access, `${BAMBOOHR_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleBamboohrCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<BamboohrConnection> {
  return decodeConnection(await post(access, `${BAMBOOHR_PATH}/schedule`, { intervalHours, enabled }));
}
