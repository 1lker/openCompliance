import type { components } from "../generated/schema";
import { isMember, isRecord, isTimestamp } from "./helpers";
import { fetchJson } from "./transport";

export type EngagementContinuity = components["schemas"]["EngagementContinuity"];
export type CheckContinuity = components["schemas"]["CheckContinuity"];
export type ContinuityInterval = components["schemas"]["ContinuityInterval"];

const STATES: ReadonlySet<unknown> = new Set(["complete", "incomplete", "not_collected", "not_connected"]);

function isInterval(value: unknown): value is ContinuityInterval {
  return isRecord(value) && isTimestamp(value.from) && isTimestamp(value.until) && STATES.has(value.state)
    && (value.reason === undefined || typeof value.reason === "string");
}

function isCheck(value: unknown): value is CheckContinuity {
  return isRecord(value) && value.source === "github" && typeof value.repositoryId === "string"
    && (value.repository === null || typeof value.repository === "string")
    && Array.isArray(value.intervals) && value.intervals.length > 0 && value.intervals.every(isInterval)
    && typeof value.gaps === "number"
    && value.gaps === value.intervals.filter((interval: ContinuityInterval) => interval.state !== "complete").length;
}

/** Collection continuity of each automated check over the engagement's period. */
export async function readContinuity(engagementId: string, signal: AbortSignal): Promise<EngagementContinuity> {
  const payload = await fetchJson(`/api/audit-engagements/${encodeURIComponent(engagementId)}/continuity`, {
    method: "GET",
    signal,
  });
  if (!isRecord(payload) || !isMember(payload.access) || !isTimestamp(payload.from) || !isTimestamp(payload.until)
    || !Array.isArray(payload.checks) || !payload.checks.every(isCheck)) {
    throw new Error("Invalid engagement continuity");
  }
  return payload as EngagementContinuity;
}
