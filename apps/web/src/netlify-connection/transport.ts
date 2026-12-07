import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type NetlifyConnection = components["schemas"]["NetlifyConnection"];
export type NetlifyRun = components["schemas"]["NetlifyRun"];
export type NetlifyCheckSummary = components["schemas"]["NetlifyCheckSummary"];
export type NetlifyPermission = components["schemas"]["NetlifyPermission"];
export type NetlifySchedule = components["schemas"]["NetlifySchedule"];

export const NETLIFY_PATH = "/api/connectors/netlify";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const failures = new Set(["token_unreadable", "token_refused"]);
const coverages = new Set(["complete", "partial", "unknown"]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isCheckSummary(value: unknown): value is NetlifyCheckSummary {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.title === "string"
    && typeof value.checkId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons);
}

function isRun(value: unknown): value is NetlifyRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && Array.isArray(value.checks) && value.checks.every(isCheckSummary);
}

function isSchedule(value: unknown): value is NetlifySchedule | null {
  return value === null || (isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isInteger(value.intervalHours)
    && value.intervalHours > 0);
}

function isPermission(value: unknown): value is NetlifyPermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function decodeConnection(payload: unknown): NetlifyConnection {
  if (!isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.target)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || typeof payload.readOnlyWarning !== "string"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !(payload.latestRun === null || isRun(payload.latestRun))) {
    throw new Error("Invalid Netlify connection");
  }
  return payload as unknown as NetlifyConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadNetlifyConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<NetlifyConnection> {
  return decodeConnection(await requestControlPayload(NETLIFY_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runNetlifyChecks(access: WorkspaceAccess): Promise<NetlifyConnection> {
  return decodeConnection(await post(access, `${NETLIFY_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleNetlifyChecks(access: WorkspaceAccess, intervalHours: number, enabled: boolean): Promise<NetlifyConnection> {
  return decodeConnection(await post(access, `${NETLIFY_PATH}/schedule`, { intervalHours, enabled }));
}
