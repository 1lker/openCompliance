import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import type { components } from "../generated/schema";
import { isRecord, isTimestamp } from "../shared/decoders";
import { isMember } from "./helpers";
import { fetchJson } from "./transport";

export type EngagementContinuity = components["schemas"]["EngagementContinuity"];
export type CheckContinuity = components["schemas"]["CheckContinuity"];
export type ContinuityInterval = components["schemas"]["ContinuityInterval"];

const STATES: ReadonlySet<unknown> = new Set(["complete", "incomplete", "not_collected", "not_connected"]);
const REASONS: ReadonlySet<unknown> = new Set<ContinuityInterval["reason"]>([
  "missing_permission", "pagination_gap", "rate_limit", "source_unavailable", "credential_refused",
  "out_of_licence", "unconfirmed_roster", "setting_not_set", "overlapping_settings", "no_people_roster",
  "not_stated",
  "not_in_use",
  "too_early",
  "contradictory",
  "everything_left_out",
]);

function isInterval(value: unknown): value is ContinuityInterval {
  return isRecord(value) && isTimestamp(value.from) && isTimestamp(value.until) && STATES.has(value.state)
    && (value.reason === undefined || REASONS.has(value.reason));
}

function isProvider(value: unknown): value is ConnectorProvider {
  return typeof value === "string" && Object.hasOwn(providerDisplay, value);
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
    || typeof payload.githubConnected !== "boolean"
    || !Array.isArray(payload.uncheckedConnectors) || !payload.uncheckedConnectors.every(isProvider)
    || !Array.isArray(payload.checks) || !payload.checks.every(isCheck)) {
    throw new Error("Invalid engagement continuity");
  }
  return payload as EngagementContinuity;
}
