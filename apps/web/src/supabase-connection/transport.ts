import { isCoverageReasons, isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type SupabaseConnection = components["schemas"]["SupabaseConnection"];
export type SupabaseRun = components["schemas"]["SupabaseRun"];
export type SupabaseCheckSummary = components["schemas"]["SupabaseCheckSummary"];
export type SupabaseSchedule = components["schemas"]["SupabaseSchedule"];
export type SupabasePermission = components["schemas"]["SupabasePermission"];
export type SupabaseOutcome = components["schemas"]["SupabaseOutcome"];

export const SUPABASE_PATH = "/api/connectors/supabase";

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

function isCheckSummary(value: unknown): value is SupabaseCheckSummary {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.title === "string"
    && typeof value.checkId === "string"
    && typeof value.outcome === "string" && outcomes.has(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons);
}

function isRun(value: unknown): value is SupabaseRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && Array.isArray(value.checks)
    && value.checks.every(isCheckSummary);
}

function isSchedule(value: unknown): value is SupabaseSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isPermission(value: unknown): value is SupabasePermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function decodeConnection(payload: unknown): SupabaseConnection {
  if (
    !isRecord(payload)
    || !isRecord(payload.access)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.target)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTime(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Supabase connection");
  }
  return payload as unknown as SupabaseConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadSupabaseConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<SupabaseConnection> {
  return decodeConnection(await requestControlPayload(SUPABASE_PATH, access, { signal }));
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function runSupabaseChecks(access: WorkspaceAccess): Promise<SupabaseConnection> {
  return decodeConnection(await post(access, `${SUPABASE_PATH}/runs`, {}));
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function scheduleSupabaseChecks(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<SupabaseConnection> {
  return decodeConnection(await post(access, `${SUPABASE_PATH}/schedule`, { intervalHours, enabled }));
}
