import { isCheckStatus, isConnectorHealth } from "../api";
import type { components } from "../generated/schema";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

export type JumpcloudConnection = components["schemas"]["JumpcloudConnection"];
export type JumpcloudConnectionDetails = components["schemas"]["JumpcloudConnectionDetails"];
export type JumpcloudRun = components["schemas"]["JumpcloudRun"];
export type JumpcloudScope = components["schemas"]["JumpcloudScope"];
export type JumpcloudSchedule = components["schemas"]["JumpcloudSchedule"];
export type JumpcloudConnectRequest = components["schemas"]["JumpcloudConnectRequest"];
export type JumpcloudAdministrator = components["schemas"]["JumpcloudAdministrator"];
export type JumpcloudRuleSummary = components["schemas"]["JumpcloudRuleSummary"];
export type JumpcloudDiskEncryptionAssessment = components["schemas"]["JumpcloudDiskEncryptionAssessment"];
export type JumpcloudDiskEncryptionDevice = components["schemas"]["JumpcloudDiskEncryptionDeviceResult"];
export type JumpcloudDiskEncryptionStanding = components["schemas"]["JumpcloudDiskEncryptionStanding"];
export type JumpcloudRegion = components["schemas"]["JumpcloudRegion"];
export type JumpcloudRunFailure = components["schemas"]["JumpcloudRunFailure"];
export type JumpcloudTestResult = components["schemas"]["JumpcloudTestResult"];
export type JumpcloudSourceError = components["schemas"]["JumpcloudSourceError"];

export const JUMPCLOUD_PATH = "/api/connectors/jumpcloud";
export const DISK_ENCRYPTION_RULE_ID = "jumpcloud.disk-encryption";

/** Matches `valid_jumpcloud_id` and `MAX_ID_LENGTH` (128) in `apps/api/crates/jumpcloud/src/jumpcloud_connector/client.rs`. */
const JUMPCLOUD_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

export function isValidJumpcloudId(value: string): boolean {
  return JUMPCLOUD_ID_PATTERN.test(value);
}

const REGIONS = new Set<string>(["us", "eu", "in"]);
const TRIGGERS = new Set<string>(["scheduled", "manual"]);
const FAILURES = new Set<string>(["key_unreadable", "key_refused", "unavailable"]);
const COVERAGES = new Set<string>(["complete", "partial", "unknown"]);
const COVERAGE_REASONS = new Set<string>([
  "missing_permission",
  "pagination_gap",
  "rate_limit",
  "source_unavailable",
  "out_of_licence",
  "unconfirmed_roster",
  "setting_not_set",
  "overlapping_settings",
  "no_people_roster",
]);
const SOURCE_ERRORS = new Set<string>([
  "authentication",
  "scope_denied",
  "payment_required",
  "not_found",
  "rate_limited",
  "pagination_gap",
  "unavailable",
  "invalid_response",
  "response_too_large",
]);
const DISK_ENCRYPTION_STANDINGS = new Set<string>([
  "encrypted",
  "not_encrypted",
  "key_not_escrowed",
  "missing_encryption_report",
  "missing_from_roster",
  "missing_serial",
  "checkin_stale",
  "undecided_state",
  "platform_unknown",
  "not_decided",
  "out_of_scope",
]);
const DEVICE_PLATFORMS = new Set<string>([
  "macos",
  "windows",
  "linux",
  "ios",
  "ipados",
  "android",
  "chromeos",
  "other",
]);

function isNullableSourceError(value: unknown): value is JumpcloudSourceError | null {
  return value === null || (typeof value === "string" && SOURCE_ERRORS.has(value));
}

function isOptionalNullableSourceError(value: unknown): value is JumpcloudSourceError | null | undefined {
  return value === undefined || isNullableSourceError(value);
}

function isPerson(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.displayName === "string"
    && typeof value.active === "boolean";
}

function isSchedule(value: unknown): value is JumpcloudSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
  );
}

function isScope(value: unknown): value is JumpcloudScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isConnectionDetails(value: unknown): value is JumpcloudConnectionDetails {
  return isRecord(value)
    && typeof value.orgId === "string"
    && typeof value.orgName === "string"
    && typeof value.sendOrgHeader === "boolean"
    && isNullableString(value.providerId)
    && isSchedule(value.schedule)
    && isNullableTimestamp(value.nextRunAt)
    && typeof value.running === "boolean"
    && isTimestamp(value.connectedAt)
    && isPerson(value.connectedBy);
}

function isTestResult(value: unknown): value is JumpcloudTestResult {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.checkId === "string"
    && isCheckStatus(value.outcome)
    && typeof value.description === "string";
}

function isRuleSummary(value: unknown): value is JumpcloudRuleSummary {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.ruleVersion === "string"
    && isCheckStatus(value.outcome)
    && typeof value.coverage === "string" && COVERAGES.has(value.coverage)
    && Array.isArray(value.coverageReasons)
    && value.coverageReasons.every((reason) => typeof reason === "string" && COVERAGE_REASONS.has(reason))
    && typeof value.description === "string";
}

function isAdministrator(value: unknown): value is JumpcloudAdministrator {
  return isRecord(value)
    && typeof value.id === "string"
    && isNullableString(value.email)
    && isNullableString(value.roleName)
    && typeof value.suspended === "boolean"
    && isNullableBoolean(value.enableMultiFactor);
}

function isDiskEncryptionDevice(value: unknown): value is JumpcloudDiskEncryptionDevice {
  return isRecord(value)
    && typeof value.systemId === "string"
    && isNullableString(value.hostname)
    && isNullableString(value.displayName)
    && isNullableString(value.serialNumber)
    && isNullableString(value.os)
    && isNullableString(value.osVersion)
    && typeof value.platform === "string" && DEVICE_PLATFORMS.has(value.platform)
    && isNullableBoolean(value.active)
    && isNullableTimestamp(value.lastContact)
    && isNullableBoolean(value.fdeActive)
    && isNullableBoolean(value.keyPresent)
    && isNullableString(value.collectionTime)
    && typeof value.standing === "string" && DISK_ENCRYPTION_STANDINGS.has(value.standing)
    && (value.outcome === null || isCheckStatus(value.outcome))
    && typeof value.reason === "string";
}

function isDiskEncryptionAssessment(value: unknown): value is JumpcloudDiskEncryptionAssessment {
  return isRecord(value)
    && isCheckStatus(value.outcome)
    && typeof value.reason === "string"
    && typeof value.coverage === "string" && COVERAGES.has(value.coverage)
    && Array.isArray(value.coverageReasons)
    && value.coverageReasons.every((reason) => typeof reason === "string" && COVERAGE_REASONS.has(reason))
    && isStringArray(value.missingParameters)
    && isNonNegativeSafeInteger(value.inScope)
    && isNonNegativeSafeInteger(value.encrypted)
    && isNonNegativeSafeInteger(value.notEncrypted)
    && isNonNegativeSafeInteger(value.keyNotEscrowed)
    && isNonNegativeSafeInteger(value.missingEncryptionReport)
    && isNonNegativeSafeInteger(value.missingFromRoster)
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.devices) && value.devices.every(isDiskEncryptionDevice);
}

function isRun(value: unknown): value is JumpcloudRun {
  if (!isRecord(value)
    || typeof value.trigger !== "string" || !TRIGGERS.has(value.trigger)
    || !isTimestamp(value.startedAt) || !isTimestamp(value.finishedAt)
    || typeof value.complete !== "boolean"
    || !(value.failure === null || (typeof value.failure === "string" && FAILURES.has(value.failure)))
    || !Array.isArray(value.checks) || !value.checks.every(isTestResult)
    || !isRecord(value.receipt)
    || typeof value.receipt.receiptVersion !== "string") {
    return false;
  }
  const { inputs, assessment } = value.receipt;
  if (!isRecord(inputs)
    || typeof inputs.orgId !== "string"
    || typeof inputs.orgName !== "string"
    || !isNullableString(inputs.providerId)
    || !isTimestamp(inputs.startedAt) || !isTimestamp(inputs.observedAt)
    || !isStringArray(inputs.missingScopes)
    || !isNullableSourceError(inputs.organizationError)
    || !(inputs.administrators === null || (Array.isArray(inputs.administrators) && inputs.administrators.every(isAdministrator)))
    || !isNullableSourceError(inputs.administratorsError)
    || !Array.isArray(inputs.users)
    || !isNullableSourceError(inputs.usersError)
    || !(inputs.insightsEventCount === null || typeof inputs.insightsEventCount === "number")
    || !isNullableSourceError(inputs.insightsError)
    || !(inputs.systems === undefined || Array.isArray(inputs.systems))
    || !isOptionalNullableSourceError(inputs.systemsError)
    || !(inputs.diskEncryptionVolumes === undefined || Array.isArray(inputs.diskEncryptionVolumes))
    || !isOptionalNullableSourceError(inputs.diskEncryptionError)
    || !(inputs.bitlockerVolumes === undefined || Array.isArray(inputs.bitlockerVolumes))
    || !isOptionalNullableSourceError(inputs.bitlockerError)
    || !(inputs.diskEncryptionSettings === undefined || Array.isArray(inputs.diskEncryptionSettings))) {
    return false;
  }
  return isRecord(assessment)
    && isRuleSummary(assessment.adminMfa)
    && isRuleSummary(assessment.usersMfa)
    && isRuleSummary(assessment.leavers)
    && isRuleSummary(assessment.directoryInsights)
    && (assessment.diskEncryption === undefined || assessment.diskEncryption === null || isRuleSummary(assessment.diskEncryption))
    && (assessment.diskEncryptionDetail === undefined || assessment.diskEncryptionDetail === null || isDiskEncryptionAssessment(assessment.diskEncryptionDetail));
}

function decodeJumpcloudConnection(payload: unknown): JumpcloudConnection {
  if (!isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !(payload.region === null || (typeof payload.region === "string" && REGIONS.has(payload.region)))
    || !isConnectorHealth(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || !(payload.latestRun === null || isRun(payload.latestRun))) {
    throw new Error("Invalid JumpCloud connection");
  }
  return payload as unknown as JumpcloudConnection;
}

async function requestJumpcloud(
  suffix: string,
  init: RequestInit,
  signal?: AbortSignal,
): Promise<JumpcloudConnection> {
  const response = await fetch(`${JUMPCLOUD_PATH}${suffix}`, {
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json", ...(init.body ? { "Content-Type": "application/json" } : {}) },
    signal: withRequestTimeout(signal),
    ...init,
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  return decodeJumpcloudConnection(payload);
}

export function loadJumpcloudConnection(signal?: AbortSignal): Promise<JumpcloudConnection> {
  return requestJumpcloud("", { method: "GET" }, signal);
}

export function connectJumpcloud(request: JumpcloudConnectRequest): Promise<JumpcloudConnection> {
  return requestJumpcloud("/connect", { method: "POST", body: JSON.stringify(request) });
}

export function verifyJumpcloudConnection(): Promise<JumpcloudConnection> {
  return requestJumpcloud("/verify", { method: "POST" });
}

export function runJumpcloudTests(): Promise<JumpcloudConnection> {
  return requestJumpcloud("/runs", { method: "POST" });
}

export function scheduleJumpcloudTests(intervalHours: number, enabled: boolean): Promise<JumpcloudConnection> {
  return requestJumpcloud("/schedule", { method: "POST", body: JSON.stringify({ intervalHours, enabled }) });
}

export function disconnectJumpcloud(): Promise<JumpcloudConnection> {
  return requestJumpcloud("/disconnect", { method: "POST" });
}
