import { isConnectorHealth, isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type VercelConnection = components["schemas"]["VercelConnection"];
export type VercelRun = components["schemas"]["VercelRun"];
export type VercelCheckSummary = components["schemas"]["VercelCheckSummary"];
export type VercelPermission = components["schemas"]["VercelPermission"];
export type VercelSchedule = components["schemas"]["VercelSchedule"];
export type VercelOutcome = components["schemas"]["VercelOutcome"];
export type VercelRunFailure = components["schemas"]["VercelRunFailure"];

export const VERCEL_PATH = "/api/connectors/vercel";

const outcomes = new Set<string>(["passed", "failed", "insufficient_evidence", "not_applicable"]);
const failures = new Set<string>(["token_unreadable", "token_refused"]);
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

function isSchedule(value: unknown): value is VercelSchedule | null {
  return value === null || (isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isInteger(value.intervalHours)
    && value.intervalHours > 0);
}

function isPermission(value: unknown): value is VercelPermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function isCheckSummary(value: unknown): value is VercelCheckSummary {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.title === "string"
    && typeof value.checkId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons);
}

function isRun(value: unknown): value is VercelRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && Array.isArray(value.checks) && value.checks.every(isCheckSummary);
}

function decodeConnection(payload: unknown): VercelConnection {
  if (!isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.target)
    || !isConnectorHealth(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !(payload.latestRun === null || isRun(payload.latestRun))) {
    throw new Error("Invalid Vercel connection");
  }
  return payload as unknown as VercelConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadVercelConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<VercelConnection> {
  return decodeConnection(await requestControlPayload(VERCEL_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runVercelChecks(access: WorkspaceAccess): Promise<VercelConnection> {
  return decodeConnection(await post(access, `${VERCEL_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleVercelChecks(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<VercelConnection> {
  return decodeConnection(await post(access, `${VERCEL_PATH}/schedule`, { intervalHours, enabled }));
}
