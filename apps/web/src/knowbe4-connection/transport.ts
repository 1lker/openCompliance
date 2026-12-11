import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";

export type Knowbe4Connection = components["schemas"]["Knowbe4Connection"];
export type Knowbe4Run = components["schemas"]["Knowbe4Run"];
export type Knowbe4Schedule = components["schemas"]["Knowbe4Schedule"];
export type Knowbe4Scope = components["schemas"]["Knowbe4Scope"];
export type Knowbe4Parameters = components["schemas"]["Knowbe4Parameters"];
export type Knowbe4Assessment = components["schemas"]["Knowbe4Assessment"];
export type Knowbe4PersonResult = components["schemas"]["Knowbe4PersonResult"];
export type Knowbe4UnmatchedRosterPerson = components["schemas"]["Knowbe4UnmatchedRosterPerson"];
export type Knowbe4UnmatchedUser = components["schemas"]["Knowbe4UnmatchedUser"];
export type Knowbe4RunFailure = components["schemas"]["Knowbe4RunFailure"];
export type Knowbe4PersonStanding = components["schemas"]["Knowbe4PersonStanding"];

export const KNOWBE4_PATH = "/api/connectors/knowbe4";
export const TRAINING_COMPLETION_RULE_ID = "knowbe4-training-completion";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable"]);
const sourceErrors = new Set([
  "authentication",
  "access_denied",
  "out_of_licence",
  "rate_limited",
  "pagination_gap",
  "unavailable",
  "invalid_response",
  "response_too_large",
]);
const coverages = new Set(["complete", "partial", "unknown"]);
const hrStatuses = new Set(["active", "not_started", "leaver", "other"]);
const standings = new Set([
  "completed",
  "within_onboarding_grace",
  "overdue",
  "not_enrolled",
  "incomplete",
  "no_work_email",
  "ambiguous",
  "completion_date_unknown",
  "unknown_status",
  "not_decided",
  "excluded",
]);

function isNullableCount(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isNullableDay(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function isNullableInteger(value: unknown): value is number | null {
  return value === null || (typeof value === "number" && Number.isSafeInteger(value));
}

function isOutcome(value: unknown): value is Knowbe4Run["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isScope(value: unknown): value is Knowbe4Scope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is Knowbe4Schedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && isInterval(value.intervalHours)
  );
}

function isParameters(value: unknown): value is Knowbe4Parameters {
  return isRecord(value)
    && (value.trainingWindowDays === null || isPositiveSafeInteger(value.trainingWindowDays))
    && isNullableCount(value.onboardingGraceDays)
    && (value.excludedEmails === null || isStringArray(value.excludedEmails));
}

function isPersonResult(value: unknown): value is Knowbe4PersonResult {
  return isRecord(value)
    && typeof value.rosterPersonId === "string"
    && isNullableString(value.workEmail)
    && isNullableString(value.department)
    && isNullableDay(value.startDate)
    && isNullableInteger(value.knowbe4UserId)
    && isNullableString(value.knowbe4Status)
    && isNullableString(value.campaignName)
    && isNullableString(value.moduleName)
    && isNullableString(value.enrollmentStatus)
    && isNonNegativeSafeInteger(value.enrollmentCount)
    && isNullableTimestamp(value.latestCompletionAt)
    && typeof value.standing === "string" && standings.has(value.standing)
    && typeof value.reason === "string";
}

function isUnmatchedRosterPerson(value: unknown): value is Knowbe4UnmatchedRosterPerson {
  return isRecord(value)
    && typeof value.rosterPersonId === "string"
    && isNullableString(value.workEmail)
    && isNullableString(value.department)
    && isNullableDay(value.startDate)
    && isNullableInteger(value.archivedKnowbe4UserId)
    && typeof value.standing === "string" && standings.has(value.standing);
}

function isUnmatchedUser(value: unknown): value is Knowbe4UnmatchedUser {
  return isRecord(value)
    && typeof value.userId === "number" && Number.isSafeInteger(value.userId)
    && isNullableString(value.email)
    && isNullableString(value.status)
    && isNullableString(value.department)
    && (value.hrRosterStatus === null || (typeof value.hrRosterStatus === "string" && hrStatuses.has(value.hrRosterStatus)));
}

function isAssessment(value: unknown): value is Knowbe4Assessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && (value.sourceError === null || (typeof value.sourceError === "string" && sourceErrors.has(value.sourceError)))
    && typeof value.anonymizedConsole === "boolean"
    && isNullableString(value.accountName)
    && isNullableString(value.subscriptionLevel)
    && isNullableString(value.rosterSource)
    && typeof value.rosterComplete === "boolean"
    && isNonNegativeSafeInteger(value.campaignsObserved)
    && isNonNegativeSafeInteger(value.cancelledCampaignsIgnored)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.completed)
    && isNonNegativeSafeInteger(value.withinOnboardingGrace)
    && isNonNegativeSafeInteger(value.overdue)
    && isNonNegativeSafeInteger(value.notEnrolled)
    && isNonNegativeSafeInteger(value.incomplete)
    && isNonNegativeSafeInteger(value.undecided)
    && isNonNegativeSafeInteger(value.excluded)
    && Array.isArray(value.people) && value.people.every(isPersonResult)
    && Array.isArray(value.unmatchedRosterPeople) && value.unmatchedRosterPeople.every(isUnmatchedRosterPerson)
    && Array.isArray(value.unmatchedKnowbe4Users) && value.unmatchedKnowbe4Users.every(isUnmatchedUser);
}

function isRun(value: unknown): value is Knowbe4Run {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment);
}

function decodeConnection(payload: unknown): Knowbe4Connection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.baseUrl)
    || !isNullableString(payload.regionLabel)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !isParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid KnowBe4 connection");
  }
  return payload as unknown as Knowbe4Connection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadKnowBe4Connection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<Knowbe4Connection> {
  return decodeConnection(await requestControlPayload(KNOWBE4_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runKnowBe4Check(access: WorkspaceAccess): Promise<Knowbe4Connection> {
  return decodeConnection(await post(access, `${KNOWBE4_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleKnowBe4Check(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<Knowbe4Connection> {
  return decodeConnection(await post(access, `${KNOWBE4_PATH}/schedule`, { intervalHours, enabled }));
}
