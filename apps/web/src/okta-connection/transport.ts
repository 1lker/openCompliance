import { isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type OktaConnection = components["schemas"]["OktaConnection"];
export type OktaRun = components["schemas"]["OktaRun"];
export type OktaAccountResult = components["schemas"]["OktaAccountResult"];
export type OktaRosterEntry = components["schemas"]["OktaRosterEntry"];
export type OktaRosterChange = components["schemas"]["OktaRosterChange"];
export type OktaSchedule = components["schemas"]["OktaSchedule"];

export const OKTA_PATH = "/api/connectors/okta";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["key_unreadable", "key_refused", "no_scope", "unavailable"]);
const standings = new Set(["evaluated", "deactivated", "suspended", "excluded", "outside_roster", "unread"]);
const enrollments = new Set(["enrolled", "not_enrolled", "undetermined"]);
const enforcements = new Set(["enforced", "not_enforced", "undetermined"]);
const isoDate = /^\d{4}-\d{2}-\d{2}$/;

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isOneOf(value: unknown, values: ReadonlySet<string>): boolean {
  return value === null || (typeof value === "string" && values.has(value));
}

function isExclusion(value: unknown): boolean {
  return value === null || (isRecord(value) && typeof value.userId === "string" && typeof value.reason === "string"
    && typeof value.expiresOn === "string" && isoDate.test(value.expiresOn));
}

function isPart(value: unknown): boolean {
  return isRecord(value) && typeof value.satisfied === "number" && typeof value.total === "number";
}

function isAccount(value: unknown): value is OktaAccountResult {
  return isRecord(value) && typeof value.userId === "string" && isNullableString(value.login)
    && typeof value.standing === "string" && standings.has(value.standing)
    && Array.isArray(value.roles) && value.roles.every((role) => isRecord(role) && typeof role.roleType === "string"
      && isNullableString(role.label) && isNullableString(role.groupId))
    && isStrings(value.factorTypes)
    && isOneOf(value.enrollment, enrollments) && typeof value.smsOrVoiceOnly === "boolean"
    && isOneOf(value.enforcement, enforcements)
    && isNullableString(value.appliedRuleId) && isNullableString(value.appliedRuleName)
    && isExclusion(value.exclusion)
    && isOneOf(value.outcome, outcomes);
}

function isRun(value: unknown): value is OktaRun {
  if (!isRecord(value) || !isTime(value.finishedAt) || typeof value.outcome !== "string" || !outcomes.has(value.outcome)
    || !(value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    || typeof value.checkId !== "string" || !isRecord(value.receipt)) return false;
  const { inputs, assessment } = value.receipt;
  return isRecord(inputs) && isStrings(inputs.missingScopes)
    && isRecord(assessment) && isPart(assessment.enrollment) && isPart(assessment.enforcement)
    && Array.isArray(assessment.accounts) && assessment.accounts.every(isAccount)
    && Array.isArray(assessment.differences) && assessment.differences.every((difference) => isRecord(difference)
      && typeof difference.userId === "string" && (difference.kind === "unexpected" || difference.kind === "removed"))
    && isStrings(assessment.coverageReasons);
}

function isSchedule(value: unknown): value is OktaSchedule | null {
  return value === null || (isRecord(value) && typeof value.enabled === "boolean" && typeof value.intervalHours === "number");
}

function isEntry(value: unknown): value is OktaRosterEntry {
  return isRecord(value) && typeof value.userId === "string"
    && (value.decision === "expected" || value.decision === "excluded")
    && isNullableString(value.reason) && isNullableString(value.expiresOn) && isTime(value.decidedAt);
}

function decodeConnection(payload: unknown): OktaConnection {
  if (!isRecord(payload) || typeof payload.configured !== "boolean" || typeof payload.running !== "boolean"
    || typeof payload.disconnected !== "boolean"
    || typeof payload.health !== "string" || !healthStates.has(payload.health) || !isNullableString(payload.org)
    || !isSchedule(payload.schedule)
    || !(payload.nextRunAt === null || isTime(payload.nextRunAt))
    || !Array.isArray(payload.scopes) || !payload.scopes.every((scope) => isRecord(scope)
      && typeof scope.scope === "string" && typeof scope.purpose === "string"
      && (scope.granted === null || typeof scope.granted === "boolean"))
    || !(payload.latestRun === null || isRun(payload.latestRun))
    || !Array.isArray(payload.roster) || !payload.roster.every(isEntry)) {
    throw new Error("Invalid Okta connection");
  }
  return payload as unknown as OktaConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadOktaConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<OktaConnection> {
  return decodeConnection(await requestControlPayload(OKTA_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runOktaCheck(access: WorkspaceAccess): Promise<OktaConnection> {
  return decodeConnection(await post(access, `${OKTA_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleOktaCheck(access: WorkspaceAccess, intervalHours: number, enabled: boolean): Promise<OktaConnection> {
  return decodeConnection(await post(access, `${OKTA_PATH}/schedule`, { intervalHours, enabled }));
}

/** Records one roster decision; an exclusion carries its reason and the last day it covers. */
export async function decideOktaRoster(
  access: WorkspaceAccess,
  userId: string,
  change: OktaRosterChange,
  exclusion?: { reason: string; expiresOn: string },
): Promise<OktaConnection> {
  return decodeConnection(await post(access, `${OKTA_PATH}/roster/${encodeURIComponent(userId)}`, { change, ...exclusion }));
}
