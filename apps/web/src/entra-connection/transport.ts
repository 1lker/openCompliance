import { isConnectorHealth, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { isDifference, isRosterEntry, isRosterExclusion } from "./rosterTransport";

export {
  decideEntraRoster,
  isDifference,
  isRosterEntry,
  isRosterExclusion,
  isValidEntraObjectId,
  type EntraRosterChange,
  type EntraRosterDecision,
  type EntraRosterDifference,
  type EntraRosterEntry,
  type EntraRosterExclusion,
  type EntraRosterRequest,
} from "./rosterTransport";

type Schemas = components["schemas"];

export type EntraConnection = Schemas["EntraConnection"];
export type EntraResult = Schemas["EntraResult"];
export type EntraRun = Schemas["EntraRun"];
export type EntraEvidence = Schemas["EntraEvidence"];
export type EntraAccount = Schemas["EntraAccount"];
export type EntraRoleHolder = Schemas["EntraRoleHolder"];
export type EntraRoleHolding = Schemas["EntraRoleHolding"];
export type EntraPermission = Schemas["EntraPermission"];
export type EntraScheduleRequest = Schemas["EntraScheduleRequest"];
export type EntraCredentialSource = Schemas["EntraCredentialSource"];
export type EntraCapability = Schemas["EntraCapability"];
export type EntraEnforcement = Schemas["EntraEnforcement"];
export type EntraEnforcementSource = Schemas["EntraEnforcementSource"];
export type EntraHolderKind = Schemas["EntraHolderKind"];
export type EntraReadState = Schemas["EntraReadState"];
export type EntraRoleHeld = Schemas["EntraRoleHeld"];
export type EntraRoleScope = Schemas["EntraRoleScope"];
export type EntraSignInFailure = Schemas["EntraSignInFailure"];

export const ENTRA_CONNECTION_PATH = "/api/connectors/entra";

const RESULTS = ["passed", "failed", "insufficient_evidence", "not_applicable"] as const;
const COVERAGES = ["complete", "partial", "unknown"] as const;
const CREDENTIAL_SOURCES: readonly EntraCredentialSource[] = ["client_secret", "client_certificate"];
const CAPABILITIES: readonly EntraCapability[] = ["capable", "registered_not_capable", "not_registered", "not_read"];
const ENFORCEMENTS: readonly EntraEnforcement[] = ["enforced", "not_enforced", "not_determined"];
const ENFORCEMENT_SOURCES: readonly EntraEnforcementSource[] = ["security_defaults", "conditional_access"];
const ACCOUNT_OUTCOMES = ["passed", "failed", "insufficient_evidence", "excluded"] as const;
const EXCLUSIONS = ["disabled", "no_role"] as const;
const HOLDER_KINDS: readonly EntraHolderKind[] = ["guest", "service_principal", "not_selected", "excluded"];
const READ_STATES: readonly EntraReadState[] = ["read", "refused", "unread"];
const ROLE_HELD: readonly EntraRoleHeld[] = ["active", "eligible", "group"];
const ROLE_SCOPES: readonly EntraRoleScope[] = ["tenant", "administrative_unit", "object", "other"];
const SIGN_IN_FAILURES: readonly EntraSignInFailure[] = ["unreadable", "not_rsa_key", "refused", "unavailable"];

function isPart(value: unknown): value is EntraEvidence["capability"] {
  return isRecord(value) && isNonNegativeSafeInteger(value.satisfied) && isNonNegativeSafeInteger(value.total);
}

function isRoleHolding(value: unknown): value is EntraRoleHolding {
  return isRecord(value) && typeof value.role === "string" && isOneOf(ROLE_HELD, value.held) && isOneOf(ROLE_SCOPES, value.scope);
}

function isAccount(value: unknown): value is EntraAccount {
  return isRecord(value) && typeof value.objectId === "string"
    && isNullableString(value.displayName) && isNullableString(value.userPrincipalName)
    && isNullableBoolean(value.enabled)
    && Array.isArray(value.roles) && value.roles.every(isRoleHolding)
    && isOneOf(CAPABILITIES, value.capability) && isNullableBoolean(value.registered) && isStringArray(value.methods)
    && isOneOf(ENFORCEMENTS, value.enforcement) && (value.enforcedBy === null || isOneOf(ENFORCEMENT_SOURCES, value.enforcedBy))
    && isStringArray(value.policies)
    && isOneOf(ACCOUNT_OUTCOMES, value.outcome) && (value.excluded === null || isOneOf(EXCLUSIONS, value.excluded))
    && isTimestamp(value.accountObservedAt) && isTimestamp(value.rolesObservedAt)
    && isTimestamp(value.registrationObservedAt) && isTimestamp(value.enforcementObservedAt);
}

function isHolder(value: unknown): value is EntraRoleHolder {
  return isRecord(value) && typeof value.objectId === "string"
    && isNullableString(value.displayName)
    && isNullableString(value.userPrincipalName)
    && isOneOf(HOLDER_KINDS, value.kind) && Array.isArray(value.roles) && value.roles.every(isRoleHolding)
    && (value.exclusion === null || isRosterExclusion(value.exclusion));
}

function isEvidence(value: unknown): value is EntraEvidence {
  return isRecord(value) && isPart(value.capability) && isPart(value.enforcement)
    && isNullableBoolean(value.securityDefaults)
    && isOneOf(READ_STATES, value.eligibleAssignments) && isOneOf(READ_STATES, value.registrationDetails)
    && isOneOf(READ_STATES, value.conditionalAccess)
    && Array.isArray(value.accounts) && value.accounts.every(isAccount)
    && Array.isArray(value.otherHolders) && value.otherHolders.every(isHolder)
    && Array.isArray(value.differences) && value.differences.every(isDifference);
}

function isResultRecord(value: unknown): value is EntraResult {
  return isRecord(value) && isOneOf(RESULTS, value.result) && isOneOf(COVERAGES, value.coverage) && isStringArray(value.coverageReasons)
    && isTimestamp(value.checkedAt) && typeof value.checkId === "string"
    && (value.evidence === null || isEvidence(value.evidence));
}

function isPermission(value: unknown): value is EntraPermission {
  return isRecord(value) && typeof value.permission === "string" && typeof value.unlocks === "string"
    && isNullableString(value.licence);
}

export function isConnection(value: unknown): value is EntraConnection {
  return isRecord(value) && typeof value.configured === "boolean"
    && isRecord(value.test) && typeof value.test.ruleId === "string" && typeof value.test.title === "string"
    && Array.isArray(value.permissions) && value.permissions.every(isPermission)
    && isNonNegativeSafeInteger(value.registrationLagHours)
    && isNullableString(value.tenantId) && isNullableString(value.clientId)
    && (value.credentialSource === null || isOneOf(CREDENTIAL_SOURCES, value.credentialSource))
    && isNonNegativeSafeInteger(value.selectedAccounts)
    && Array.isArray(value.roster) && value.roster.every(isRosterEntry)
    && (value.schedule === null || (isRecord(value.schedule) && typeof value.schedule.enabled === "boolean"
      && isInterval(value.schedule.intervalHours)))
    && isConnectorHealth(value.health) && typeof value.disconnected === "boolean"
    && isNullableTimestamp(value.nextRunAt)
    && (value.lastRun === null || (isRecord(value.lastRun) && isTimestamp(value.lastRun.startedAt)
      && isNullableTimestamp(value.lastRun.finishedAt) && isNullableBoolean(value.lastRun.complete)
      && (value.lastRun.coverage === null || isOneOf(COVERAGES, value.lastRun.coverage))
      && (value.lastRun.signInFailure === null || isOneOf(SIGN_IN_FAILURES, value.lastRun.signInFailure))
      && typeof value.lastRun.requested === "boolean" && typeof value.lastRun.running === "boolean"))
    && (value.result === null || isResultRecord(value.result));
}

const jsonBody = (body: object): RequestInit => ({
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export async function loadEntraConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<EntraConnection> {
  const payload = await requestControlPayload(ENTRA_CONNECTION_PATH, access, { signal });
  if (!isConnection(payload)) throw new Error("Invalid Microsoft Entra ID connection");
  return payload;
}

export async function runEntraTest(access: WorkspaceAccess): Promise<void> {
  const payload = await requestControlPayload(`${ENTRA_CONNECTION_PATH}/runs`, access, { method: "POST" });
  if (typeof payload.runId !== "string") throw new Error("Invalid Microsoft Entra ID run");
}

/** Saves the workspace's schedule and returns the connection with it. */
export async function saveEntraSchedule(
  access: WorkspaceAccess,
  schedule: EntraScheduleRequest,
  signal: AbortSignal,
): Promise<EntraConnection> {
  const payload = await requestControlPayload(`${ENTRA_CONNECTION_PATH}/schedule`, access,
    { method: "PUT", signal, ...jsonBody(schedule) });
  if (!isConnection(payload)) throw new Error("Invalid Microsoft Entra ID connection");
  return payload;
}
