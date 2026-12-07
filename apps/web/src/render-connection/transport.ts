import { isConnectorHealth, isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type RenderConnection = components["schemas"]["RenderConnection"];
export type RenderConnectionDetails = components["schemas"]["RenderConnectionDetails"];
export type RenderConnectRequest = components["schemas"]["RenderConnectRequest"];
export type RenderParameters = components["schemas"]["RenderParameters"];
export type RenderPlan = components["schemas"]["RenderPlan"];
export type RenderRuleAssessment = components["schemas"]["RenderRuleAssessment"];
export type RenderRuleOutcome = components["schemas"]["RenderRuleOutcome"];
export type RenderRun = components["schemas"]["RenderRun"];
export type RenderRunFailure = components["schemas"]["RenderRunFailure"];
export type RenderSchedule = components["schemas"]["RenderSchedule"];
export type RenderScope = components["schemas"]["RenderScope"];
export type RenderTestResult = components["schemas"]["RenderTestResult"];

export const RENDER_PATH = "/api/connectors/render";

const plans = new Set<string>(["hobby", "pro", "scale", "enterprise", "unknown"]);
const outcomes = new Set<string>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const failures = new Set<string>(["token_unreadable", "token_refused", "no_scope", "unavailable"]);
const coverages = new Set<string>(["complete", "partial", "unknown"]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isScope(value: unknown): value is RenderScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function isSchedule(value: unknown): value is RenderSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isTestResult(value: unknown): value is RenderTestResult {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.checkId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.description === "string";
}

function isAssessment(value: unknown): value is RenderRuleAssessment {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.ruleVersion === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && typeof value.summary === "string";
}

function isRun(value: unknown): value is RenderRun {
  if (
    !isRecord(value)
    || (value.trigger !== "manual" && value.trigger !== "scheduled")
    || !isTime(value.startedAt)
    || !isTime(value.finishedAt)
    || typeof value.complete !== "boolean"
    || !(value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    || !Array.isArray(value.checks) || !value.checks.every(isTestResult)
    || !isRecord(value.receipt)
  ) {
    return false;
  }
  const { collectorVersion, inputs, assessments } = value.receipt;
  return typeof collectorVersion === "string"
    && isRecord(inputs)
    && Array.isArray(assessments) && assessments.every(isAssessment);
}

function isConnectionDetails(value: unknown): value is RenderConnectionDetails {
  return isRecord(value)
    && typeof value.targetId === "string" && value.targetId.length > 0
    && typeof value.targetName === "string"
    && typeof value.plan === "string" && plans.has(value.plan)
    && isNullableString(value.orgId)
    && typeof value.hasOrgAuditToken === "boolean"
    && isRecord(value.parameters)
    && isTime(value.connectedAt)
    && isPersonRef(value.connectedBy);
}

function decodeConnection(payload: unknown): RenderConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || typeof payload.hasTokenFile !== "boolean"
    || !isNullableString(payload.secretReference)
    || !isConnectorHealth(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Render connection");
  }
  return payload as unknown as RenderConnection;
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

export async function loadRenderConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<RenderConnection> {
  return decodeConnection(await requestControlPayload(RENDER_PATH, access, { signal }));
}

/** Verifies the server's Render API key file, seals it, and connects the workspace. */
export async function connectRender(access: WorkspaceAccess, request: RenderConnectRequest): Promise<RenderConnection> {
  return decodeConnection(await postJson(access, `${RENDER_PATH}/connect`, request));
}

/** Verifies the stored Render API key (and optional organization audit key) live against Render. */
export async function verifyRenderConnection(access: WorkspaceAccess): Promise<RenderConnection> {
  return decodeConnection(await postEmpty(access, `${RENDER_PATH}/verify`));
}

/** Runs all 29 Render compliance tests and records the results. */
export async function runRenderTests(access: WorkspaceAccess): Promise<RenderConnection> {
  return decodeConnection(await postEmpty(access, `${RENDER_PATH}/runs`));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleRenderTests(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<RenderConnection> {
  return decodeConnection(await postJson(access, `${RENDER_PATH}/schedule`, { intervalHours, enabled }));
}

/** Removes the sealed Render API key, stops scheduled runs, and marks Render disconnected. */
export async function disconnectRender(access: WorkspaceAccess): Promise<RenderConnection> {
  return decodeConnection(await postEmpty(access, `${RENDER_PATH}/disconnect`));
}
