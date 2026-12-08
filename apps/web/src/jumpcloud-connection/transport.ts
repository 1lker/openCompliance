import { isCheckStatus, isConnectorHealth, isRecord } from "../api";
import { ControlApiError } from "../controls/transport";
import type { components } from "../generated/schema";
import { REQUEST_TIMEOUT_MS } from "../requestTimeout";

export type JumpcloudConnection = components["schemas"]["JumpcloudConnection"];
export type JumpcloudConnectionDetails = components["schemas"]["JumpcloudConnectionDetails"];
export type JumpcloudRun = components["schemas"]["JumpcloudRun"];
export type JumpcloudScope = components["schemas"]["JumpcloudScope"];
export type JumpcloudSchedule = components["schemas"]["JumpcloudSchedule"];
export type JumpcloudConnectRequest = components["schemas"]["JumpcloudConnectRequest"];
export type JumpcloudAdministrator = components["schemas"]["JumpcloudAdministrator"];
export type JumpcloudRuleSummary = components["schemas"]["JumpcloudRuleSummary"];
export type JumpcloudRegion = components["schemas"]["JumpcloudRegion"];
export type JumpcloudRunFailure = components["schemas"]["JumpcloudRunFailure"];
export type JumpcloudTestResult = components["schemas"]["JumpcloudTestResult"];
export type JumpcloudSourceError = components["schemas"]["JumpcloudSourceError"];

export const JUMPCLOUD_PATH = "/api/connectors/jumpcloud";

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
]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isNullableBool(value: unknown): value is boolean | null {
  return value === null || typeof value === "boolean";
}

function isNullableSourceError(value: unknown): value is JumpcloudSourceError | null {
  return value === null || (typeof value === "string" && SOURCE_ERRORS.has(value));
}

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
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
    && isNullableBool(value.granted);
}

function isConnectionDetails(value: unknown): value is JumpcloudConnectionDetails {
  return isRecord(value)
    && typeof value.orgId === "string"
    && typeof value.orgName === "string"
    && typeof value.sendOrgHeader === "boolean"
    && isNullableString(value.providerId)
    && isSchedule(value.schedule)
    && (value.nextRunAt === null || isTime(value.nextRunAt))
    && typeof value.running === "boolean"
    && isTime(value.connectedAt)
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
    && isNullableBool(value.enableMultiFactor);
}

function isRun(value: unknown): value is JumpcloudRun {
  if (!isRecord(value)
    || typeof value.trigger !== "string" || !TRIGGERS.has(value.trigger)
    || !isTime(value.startedAt) || !isTime(value.finishedAt)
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
    || !isTime(inputs.startedAt) || !isTime(inputs.observedAt)
    || !isStrings(inputs.missingScopes)
    || !isNullableSourceError(inputs.organizationError)
    || !(inputs.administrators === null || (Array.isArray(inputs.administrators) && inputs.administrators.every(isAdministrator)))
    || !isNullableSourceError(inputs.administratorsError)
    || !Array.isArray(inputs.users)
    || !isNullableSourceError(inputs.usersError)
    || !(inputs.insightsEventCount === null || typeof inputs.insightsEventCount === "number")
    || !isNullableSourceError(inputs.insightsError)) {
    return false;
  }
  return isRecord(assessment)
    && isRuleSummary(assessment.adminMfa)
    && isRuleSummary(assessment.usersMfa)
    && isRuleSummary(assessment.leavers)
    && isRuleSummary(assessment.directoryInsights);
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
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const response = await fetch(`${JUMPCLOUD_PATH}${suffix}`, {
    credentials: "same-origin",
    cache: "no-store",
    headers: { Accept: "application/json", ...(init.body ? { "Content-Type": "application/json" } : {}) },
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    ...init,
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(
      response.status,
      isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined,
      payload,
    );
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
