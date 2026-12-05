import { isConnectorHealth, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";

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

function oneOf<T extends string>(values: readonly T[]) {
  return (value: unknown): value is T => typeof value === "string" && (values as readonly string[]).includes(value);
}

const isResult = oneOf<EntraResult["result"]>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const isCoverage = oneOf<EntraResult["coverage"]>(["complete", "partial", "unknown"]);
const isCredentialSource = oneOf<EntraCredentialSource>(["client_secret", "client_certificate"]);
const isCapability = oneOf<EntraCapability>(["capable", "registered_not_capable", "not_registered", "not_read"]);
const isEnforcement = oneOf<EntraEnforcement>(["enforced", "not_enforced", "not_determined"]);
const isEnforcementSource = oneOf<EntraEnforcementSource>(["security_defaults", "conditional_access"]);
const isAccountOutcome = oneOf<EntraAccount["outcome"]>(["passed", "failed", "insufficient_evidence", "excluded"]);
const isExclusion = oneOf<NonNullable<EntraAccount["excluded"]>>(["disabled", "no_role"]);
const isHolderKind = oneOf<EntraHolderKind>(["guest", "service_principal", "not_selected"]);
const isReadState = oneOf<EntraReadState>(["read", "refused", "unread"]);
const isRoleHeld = oneOf<EntraRoleHeld>(["active", "eligible", "group"]);
const isRoleScope = oneOf<EntraRoleScope>(["tenant", "administrative_unit", "object", "other"]);
const isSignInFailure = oneOf<EntraSignInFailure>(["unreadable", "not_rsa_key", "refused", "unavailable"]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isOptionalTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isOptionalString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isOptionalBoolean(value: unknown): value is boolean | null {
  return value === null || typeof value === "boolean";
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isPart(value: unknown): value is EntraEvidence["capability"] {
  return isRecord(value) && isCount(value.satisfied) && isCount(value.total);
}

function isRoleHolding(value: unknown): value is EntraRoleHolding {
  return isRecord(value) && typeof value.role === "string" && isRoleHeld(value.held) && isRoleScope(value.scope);
}

function isAccount(value: unknown): value is EntraAccount {
  return isRecord(value) && typeof value.objectId === "string"
    && isOptionalString(value.displayName) && isOptionalString(value.userPrincipalName)
    && isOptionalBoolean(value.enabled)
    && Array.isArray(value.roles) && value.roles.every(isRoleHolding)
    && isCapability(value.capability) && isOptionalBoolean(value.registered) && isStrings(value.methods)
    && isEnforcement(value.enforcement) && (value.enforcedBy === null || isEnforcementSource(value.enforcedBy))
    && isStrings(value.policies)
    && isAccountOutcome(value.outcome) && (value.excluded === null || isExclusion(value.excluded))
    && isTime(value.accountObservedAt) && isTime(value.rolesObservedAt)
    && isTime(value.registrationObservedAt) && isTime(value.enforcementObservedAt);
}

function isHolder(value: unknown): value is EntraRoleHolder {
  return isRecord(value) && typeof value.objectId === "string" && isOptionalString(value.displayName)
    && isHolderKind(value.kind) && Array.isArray(value.roles) && value.roles.every(isRoleHolding);
}

function isEvidence(value: unknown): value is EntraEvidence {
  return isRecord(value) && isPart(value.capability) && isPart(value.enforcement)
    && isOptionalBoolean(value.securityDefaults)
    && isReadState(value.eligibleAssignments) && isReadState(value.registrationDetails)
    && isReadState(value.conditionalAccess)
    && Array.isArray(value.accounts) && value.accounts.every(isAccount)
    && Array.isArray(value.otherHolders) && value.otherHolders.every(isHolder);
}

function isResultRecord(value: unknown): value is EntraResult {
  return isRecord(value) && isResult(value.result) && isCoverage(value.coverage) && isStrings(value.coverageReasons)
    && isTime(value.checkedAt) && typeof value.checkId === "string"
    && (value.evidence === null || isEvidence(value.evidence));
}

function isPermission(value: unknown): value is EntraPermission {
  return isRecord(value) && typeof value.permission === "string" && typeof value.unlocks === "string"
    && isOptionalString(value.licence);
}

function isConnection(value: unknown): value is EntraConnection {
  return isRecord(value) && typeof value.configured === "boolean"
    && isRecord(value.test) && typeof value.test.ruleId === "string" && typeof value.test.title === "string"
    && Array.isArray(value.permissions) && value.permissions.every(isPermission)
    && isCount(value.registrationLagHours)
    && isOptionalString(value.tenantId) && isOptionalString(value.clientId)
    && (value.credentialSource === null || isCredentialSource(value.credentialSource))
    && isCount(value.selectedAccounts)
    && (value.schedule === null || (isRecord(value.schedule) && typeof value.schedule.enabled === "boolean"
      && isInterval(value.schedule.intervalHours)))
    && isConnectorHealth(value.health) && typeof value.disconnected === "boolean"
    && isOptionalTime(value.nextRunAt)
    && (value.lastRun === null || (isRecord(value.lastRun) && isTime(value.lastRun.startedAt)
      && isOptionalTime(value.lastRun.finishedAt) && isOptionalBoolean(value.lastRun.complete)
      && (value.lastRun.coverage === null || isCoverage(value.lastRun.coverage))
      && (value.lastRun.signInFailure === null || isSignInFailure(value.lastRun.signInFailure))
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
