import { isConnectorHealth, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type HerokuConnection = components["schemas"]["HerokuConnection"];
export type HerokuConnectionDetails = components["schemas"]["HerokuConnectionDetails"];
export type HerokuParameters = components["schemas"]["HerokuParameters"];
export type HerokuPlan = components["schemas"]["HerokuPlan"];
export type HerokuRuleOutcome = components["schemas"]["HerokuRuleOutcome"];
export type HerokuRun = components["schemas"]["HerokuRun"];
export type HerokuRunFailure = components["schemas"]["HerokuRunFailure"];
export type HerokuRunTrigger = components["schemas"]["HerokuRunTrigger"];
export type HerokuSchedule = components["schemas"]["HerokuSchedule"];
export type HerokuScope = components["schemas"]["HerokuScope"];
export type HerokuTestResult = components["schemas"]["HerokuTestResult"];
export type HerokuConnectRequest = components["schemas"]["HerokuConnectRequest"];
export type HerokuScheduleRequest = components["schemas"]["HerokuScheduleRequest"];

export const HEROKU_PATH = "/api/connectors/heroku";

const PLANS: ReadonlySet<string> = new Set<HerokuPlan>(["personal", "teams", "enterprise", "unknown"]);
const OUTCOMES: ReadonlySet<string> = new Set<HerokuRuleOutcome>([
  "passed", "failed", "insufficient_evidence", "not_applicable",
]);
const RUN_FAILURES: ReadonlySet<string> = new Set<HerokuRunFailure>([
  "token_unreadable", "token_refused", "no_scope", "unavailable",
]);
const TRIGGERS: ReadonlySet<string> = new Set<HerokuRunTrigger>(["scheduled", "manual"]);

const STRING_ARRAY_PARAM_KEYS = [
  "allowedCollaboratorDomains",
  "allowedDefaultRoles",
  "allowedEmailDomains",
  "approvedCollaboratorEmails",
  "approvedExternalMembers",
  "approvedKeyFingerprints",
  "approvedNonFederatedAccounts",
  "ephemeralCacheAddons",
  "exemptAddons",
  "externalTlsDomains",
  "internalApps",
  "productionApps",
  "publicFacingSpaces",
] as const;

const NUMBER_PARAM_KEYS = [
  "leaverGraceDays",
  "maxEnterpriseManagers",
  "maxPendingInvitationDays",
  "maxSshKeyAgeDays",
  "maxTeamAdmins",
  "maxTokenAgeDays",
  "minArchiveMonths",
  "minCertDaysRemaining",
  "minEnterpriseManagers",
  "minIpv4PrefixLength",
  "minTeamAdmins",
] as const;

const BOOLEAN_PARAM_KEYS = [
  "failOnAllowlistExceptions",
  "failOnDeprecatedStack",
  "requireProductionHa",
  "requireShieldDataPlans",
  "requireShieldSpace",
  "requireTokenExpiry",
] as const;

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isNullableStringArray(value: unknown): value is string[] | null {
  return value === null || value === undefined
    || (Array.isArray(value) && value.every((item) => typeof item === "string"));
}

function isNullableNonNegativeInt(value: unknown): value is number | null {
  return value === null || value === undefined || isNonNegativeInt(value);
}

function isNullableBoolean(value: unknown): value is boolean | null {
  return value === null || value === undefined || typeof value === "boolean";
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isParameters(value: unknown): value is HerokuParameters {
  if (!isRecord(value)) return false;
  for (const key of STRING_ARRAY_PARAM_KEYS) {
    if (!isNullableStringArray(value[key])) return false;
  }
  for (const key of NUMBER_PARAM_KEYS) {
    if (!isNullableNonNegativeInt(value[key])) return false;
  }
  for (const key of BOOLEAN_PARAM_KEYS) {
    if (!isNullableBoolean(value[key])) return false;
  }
  return true;
}

function isConnectionDetails(value: unknown): value is HerokuConnectionDetails {
  return isRecord(value)
    && typeof value.targetId === "string" && value.targetId.length > 0
    && typeof value.targetName === "string"
    && typeof value.plan === "string" && PLANS.has(value.plan)
    && isTime(value.connectedAt)
    && isPersonRef(value.connectedBy)
    && isParameters(value.parameters);
}

function isSchedule(value: unknown): value is HerokuSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isTestResult(value: unknown): value is HerokuTestResult {
  return isRecord(value)
    && typeof value.ruleId === "string" && value.ruleId.length > 0
    && typeof value.checkId === "string" && value.checkId.length > 0
    && typeof value.outcome === "string" && OUTCOMES.has(value.outcome)
    && typeof value.description === "string";
}

function isRun(value: unknown): value is HerokuRun {
  return isRecord(value)
    && typeof value.trigger === "string" && TRIGGERS.has(value.trigger)
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && RUN_FAILURES.has(value.failure)))
    && Array.isArray(value.checks) && value.checks.every(isTestResult);
}

function isScope(value: unknown): value is HerokuScope {
  return isRecord(value)
    && typeof value.scope === "string" && value.scope.length > 0
    && typeof value.purpose === "string";
}

function decodeConnection(payload: unknown): HerokuConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || typeof payload.hasTokenFile !== "boolean"
    || typeof payload.disconnected !== "boolean"
    || typeof payload.running !== "boolean"
    || !isConnectorHealth(payload.health)
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Heroku connection");
  }
  return payload as unknown as HerokuConnection;
}

function postJson(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function postEmpty(access: WorkspaceAccess, path: string) {
  return requestControlPayload(path, access, { method: "POST" });
}

export async function loadHerokuConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<HerokuConnection> {
  return decodeConnection(await requestControlPayload(HEROKU_PATH, access, { signal }));
}

/**
 * Verifies the server-side `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE`, seals the token, and saves the
 * connection. Credentials are never accepted in HTTP request payloads.
 */
export async function connectHeroku(
  access: WorkspaceAccess,
  request: HerokuConnectRequest = {},
): Promise<HerokuConnection> {
  const body: HerokuConnectRequest = {};
  if (request.plan !== undefined && request.plan !== null) body.plan = request.plan;
  if (request.parameters !== undefined && request.parameters !== null) body.parameters = request.parameters;
  return decodeConnection(await postJson(access, `${HEROKU_PATH}/connect`, body));
}

/** Re-validates the stored sealed Heroku token against `GET /account`. */
export async function verifyHerokuConnection(access: WorkspaceAccess): Promise<HerokuConnection> {
  return decodeConnection(await postEmpty(access, `${HEROKU_PATH}/verify`));
}

/** Runs all 28 read-only Heroku compliance tests immediately. */
export async function runHerokuTests(access: WorkspaceAccess): Promise<HerokuConnection> {
  return decodeConnection(await postEmpty(access, `${HEROKU_PATH}/runs`));
}

/** Saves the workspace's Heroku schedule (1 to 168 hours, on or off) and optional rule parameters. */
export async function scheduleHerokuTests(
  access: WorkspaceAccess,
  request: HerokuScheduleRequest,
): Promise<HerokuConnection> {
  const body: HerokuScheduleRequest = {
    intervalHours: request.intervalHours,
    enabled: request.enabled,
    ...(request.parameters !== undefined ? { parameters: request.parameters } : {}),
  };
  return decodeConnection(await postJson(access, `${HEROKU_PATH}/schedule`, body));
}

/** Deletes the sealed Heroku token, stops scheduled runs, and retains earlier results and receipts. */
export async function disconnectHeroku(access: WorkspaceAccess): Promise<HerokuConnection> {
  return decodeConnection(await postEmpty(access, `${HEROKU_PATH}/disconnect`));
}
