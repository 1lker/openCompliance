import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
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

export type OnepasswordConnection = components["schemas"]["OnepasswordConnection"];
export type OnepasswordRun = components["schemas"]["OnepasswordRun"];
export type OnepasswordSchedule = components["schemas"]["OnepasswordSchedule"];
export type OnepasswordScope = components["schemas"]["OnepasswordScope"];
export type OnepasswordParameters = components["schemas"]["OnepasswordParameters"];
export type OnepasswordMfaParameters = components["schemas"]["OnepasswordMfaParameters"];
export type OnepasswordAssessment = components["schemas"]["OnepasswordAssessment"];
export type OnepasswordPersonResult = components["schemas"]["OnepasswordPersonResult"];
export type OnepasswordUnmatchedAccount = components["schemas"]["OnepasswordUnmatchedAccount"];
export type OnepasswordUnmatchedStanding = components["schemas"]["OnepasswordUnmatchedStanding"];
export type OnepasswordMfaAccountStanding = components["schemas"]["OnepasswordMfaAccountStanding"];
export type OnepasswordMfaAccountResult = components["schemas"]["OnepasswordMfaAccountResult"];
export type OnepasswordMfaAssessment = components["schemas"]["OnepasswordMfaAssessment"];
export type OnepasswordUserEventMetadata = components["schemas"]["OnepasswordUserEventMetadata"];
export type OnepasswordFailure = components["schemas"]["OnepasswordFailure"];
export type OnepasswordVaultState = components["schemas"]["OnepasswordVaultState"];
export type OnepasswordPersonStanding = components["schemas"]["OnepasswordPersonStanding"];

export const ONEPASSWORD_PATH = "/api/connectors/onepassword";
export const ONEPASSWORD_RULE_ID = "onepassword-enrolment-and-leavers";
export const ONEPASSWORD_MFA_RULE_ID = "onepassword-mfa-not-disabled";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "not_applicable", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable", "token_refused", "rate_limited", "token_unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const hrStatuses = new Set(["active", "not_started", "leaver", "other"]);
const vaultStates = new Set(["active", "suspended", "unknown"]);
const standings = new Set([
  "active_enrolled",
  "leaver_suspended",
  "leaver_no_account",
  "leaver_within_grace",
  "not_started",
  "active_no_vault_account",
  "active_vault_suspended",
  "leaver_active_after_grace",
  "leaver_grace_not_set",
  "leaver_no_end_date",
  "no_work_email",
  "ambiguous",
  "vault_state_unknown",
  "roster_status_unknown",
]);
const unmatchedStandings = new Set([
  "approved",
  "unapproved_active",
  "approval_not_set",
  "suspended",
  "vault_state_unknown",
  "recorded_only",
]);
const mfaStandings = new Set([
  "no_disable_event",
  "reenrolled",
  "mfa_disabled",
  "timestamp_ambiguous",
  "vault_state_unknown",
  "inactive_suspended",
  "sso_enforced",
  "sso_setting_not_set",
]);

function isNullableCount(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isOptionalCount(value: unknown): value is number | undefined {
  return value === undefined || isNonNegativeSafeInteger(value);
}

function isNullableStringArray(value: unknown): value is string[] | null {
  return value === null || isStringArray(value);
}

function isNullableDay(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function isOutcome(value: unknown): value is OnepasswordRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isVaultState(value: unknown): value is OnepasswordVaultState {
  return typeof value === "string" && vaultStates.has(value);
}

function isScope(value: unknown): value is OnepasswordScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is OnepasswordSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && isPositiveSafeInteger(value.intervalHours)
  );
}

function isParameters(value: unknown): value is OnepasswordParameters {
  return isRecord(value)
    && isNullableCount(value.leaverGraceDays)
    && isNullableStringArray(value.approvedUnmatchedAccounts);
}

function isMfaParameters(value: unknown): value is OnepasswordMfaParameters {
  return isRecord(value) && isNullableBoolean(value.ssoEnforced);
}

function isUserEventMetadata(value: unknown): value is OnepasswordUserEventMetadata {
  return isRecord(value)
    && isNonNegativeSafeInteger(value.signInCount)
    && isNonNegativeSafeInteger(value.mfaSignInCount)
    && isNonNegativeSafeInteger(value.failedMfaSignInCount)
    && isNullableTimestamp(value.lastSignInAt)
    && isNullableTimestamp(value.lastMfaSignInAt)
    && isNonNegativeSafeInteger(value.mfaEventCount)
    && isNullableString(value.lastMfaEventAction)
    && isNullableTimestamp(value.lastMfaEventAt);
}

function isPersonResult(value: unknown): value is OnepasswordPersonResult {
  return isRecord(value)
    && typeof value.personId === "string"
    && isNullableString(value.workEmail)
    && typeof value.hrStatus === "string" && hrStatuses.has(value.hrStatus)
    && isNullableDay(value.endDate)
    && isNullableString(value.matchedUserId)
    && isNullableString(value.vaultEmail)
    && isNullableString(value.vaultDisplayName)
    && (value.vaultState === null || isVaultState(value.vaultState))
    && isNullableString(value.vaultRawState)
    && typeof value.standing === "string" && standings.has(value.standing)
    && typeof value.reason === "string"
    && isUserEventMetadata(value.events);
}

function isUnmatchedAccount(value: unknown): value is OnepasswordUnmatchedAccount {
  return isRecord(value)
    && typeof value.userId === "string"
    && typeof value.email === "string"
    && isNullableString(value.displayName)
    && isVaultState(value.state)
    && isNullableString(value.rawState)
    && isNullableTimestamp(value.createTime)
    && isUserEventMetadata(value.events)
    && (value.standing === undefined || (typeof value.standing === "string" && unmatchedStandings.has(value.standing)))
    && (value.reason === undefined || typeof value.reason === "string");
}

function isAssessment(value: unknown): value is OnepasswordAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && isNullableString(value.rosterSource)
    && typeof value.rosterComplete === "boolean"
    && typeof value.scimUnsupported === "boolean"
    && isNonNegativeSafeInteger(value.lookbackDays)
    && isNonNegativeSafeInteger(value.eventsScanned)
    && isNonNegativeSafeInteger(value.mfaEventsTotal)
    && isNonNegativeSafeInteger(value.signInEventsTotal)
    && isNonNegativeSafeInteger(value.accountMfaDisabledEvents)
    && isNonNegativeSafeInteger(value.activePeople)
    && isNonNegativeSafeInteger(value.activeEnrolled)
    && isNonNegativeSafeInteger(value.activeMissingOrSuspended)
    && isNonNegativeSafeInteger(value.leaversTotal)
    && isNonNegativeSafeInteger(value.leaversSatisfied)
    && isNonNegativeSafeInteger(value.leaversActivePastGrace)
    && isNonNegativeSafeInteger(value.leaversWithinGrace)
    && isNonNegativeSafeInteger(value.undecided)
    && isNonNegativeSafeInteger(value.unmatchedAccountsCount)
    && isOptionalCount(value.unmatchedActiveApproved)
    && isOptionalCount(value.unmatchedActiveUnapproved)
    && isOptionalCount(value.unmatchedWaitingApproval)
    && Array.isArray(value.people) && value.people.every(isPersonResult)
    && Array.isArray(value.unmatchedAccounts) && value.unmatchedAccounts.every(isUnmatchedAccount);
}

function isMfaAccountResult(value: unknown): value is OnepasswordMfaAccountResult {
  return isRecord(value)
    && typeof value.userId === "string"
    && typeof value.email === "string"
    && isNullableString(value.displayName)
    && isVaultState(value.state)
    && isNullableString(value.rawState)
    && typeof value.standing === "string" && mfaStandings.has(value.standing)
    && typeof value.reason === "string"
    && isNonNegativeSafeInteger(value.mfaDisableCount)
    && isNullableTimestamp(value.lastMfaDisableAt)
    && isNonNegativeSafeInteger(value.mfaCreateCount)
    && isNullableTimestamp(value.lastMfaCreateAt)
    && typeof value.accountMfaDisableApplied === "boolean";
}

function isMfaAssessment(value: unknown): value is OnepasswordMfaAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && typeof value.scimUnsupported === "boolean"
    && isNonNegativeSafeInteger(value.lookbackDays)
    && isNonNegativeSafeInteger(value.eventsScanned)
    && isNonNegativeSafeInteger(value.mfaEventsTotal)
    && isNonNegativeSafeInteger(value.accountMfaDisabledEvents)
    && isNonNegativeSafeInteger(value.unattributedUserMfaDisableEvents)
    && isNonNegativeSafeInteger(value.activeAccounts)
    && isNonNegativeSafeInteger(value.suspendedAccounts)
    && isNonNegativeSafeInteger(value.activeClean)
    && isNonNegativeSafeInteger(value.activeReenrolled)
    && isNonNegativeSafeInteger(value.activeMfaDisabled)
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.accounts) && value.accounts.every(isMfaAccountResult);
}

function isRun(value: unknown): value is OnepasswordRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment)
    && isNullableString(value.mfaCheckId)
    && (value.mfaAssessment === null || isMfaAssessment(value.mfaAssessment));
}

function decodeConnection(payload: unknown): OnepasswordConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.accountId)
    || !isNullableString(payload.baseUrl)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !isParameters(payload.parameters)
    || !isMfaParameters(payload.mfaParameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid 1Password connection");
  }
  return payload as unknown as OnepasswordConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadOnePasswordConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<OnepasswordConnection> {
  return decodeConnection(await requestControlPayload(ONEPASSWORD_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runOnePasswordCheck(access: WorkspaceAccess): Promise<OnepasswordConnection> {
  return decodeConnection(await post(access, `${ONEPASSWORD_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleOnePasswordCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<OnepasswordConnection> {
  return decodeConnection(await post(access, `${ONEPASSWORD_PATH}/schedule`, { intervalHours, enabled }));
}
