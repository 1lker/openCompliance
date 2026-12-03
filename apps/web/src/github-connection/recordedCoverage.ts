import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { paths } from "../generated/schema";

export type RecordedCoverage = paths["/api/connectors/github/coverage"]["get"]["responses"][200]["content"]["application/json"];
type Window = NonNullable<NonNullable<RecordedCoverage["coverage"]>["lastWindow"]>;

function record(value: unknown) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    && Number.isFinite(Date.parse(value));
}

function instant(value: string) {
  const fraction = value.match(/\.(\d+)/)?.[1] ?? "";
  return BigInt(Date.parse(value)) * 1_000_000n + BigInt(fraction.padEnd(9, "0").slice(3));
}

function isRepository(value: unknown): value is string {
  return typeof value === "string" && /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/.test(value)
    && value.split("/").every((segment) => segment !== "." && segment !== "..");
}

function decodeWindow(value: unknown): Window {
  const { from, until, recordedAt, complete, reason, captured } = record(value);
  if (!isTimestamp(from) || !isTimestamp(until) || !isTimestamp(recordedAt) || instant(from) >= instant(until)) throw new ControlScopeError();
  if (complete === true && reason === null && typeof captured === "number" && Number.isSafeInteger(captured) && captured >= 0) {
    return { from, until, recordedAt, complete, reason, captured };
  }
  if (complete === false && typeof reason === "string" && captured === null) return { from, until, recordedAt, complete, reason, captured };
  throw new ControlScopeError();
}

function decodeCadence(value: unknown): RecordedCoverage["cadence"] {
  if (value === null) return null;
  const { intervalHours, nextDueAt } = record(value);
  if (typeof intervalHours !== "number" || !Number.isInteger(intervalHours) || intervalHours < 1 || intervalHours > 168
    || !isTimestamp(nextDueAt)) throw new ControlScopeError();
  return { intervalHours, nextDueAt };
}

function decodeCoverage(value: unknown, access: WorkspaceAccess): RecordedCoverage {
  const { asOf, cadence, configured, coverage, freshness, lastVerifiedAt, memberId, repository, scopeStatus, workspaceId } = record(value);
  if (workspaceId !== access.workspaceId || memberId !== access.memberId || !isTimestamp(asOf)) throw new ControlScopeError();
  const base = { workspaceId, memberId, asOf };
  if (scopeStatus !== "recorded") {
    if (lastVerifiedAt !== null || coverage !== null || cadence !== null || freshness !== "unknown") throw new ControlScopeError();
    const withoutCoverage = { ...base, lastVerifiedAt, coverage, cadence, freshness } as const;
    if (scopeStatus === "not_configured" && configured === false && repository === null) {
      return { ...withoutCoverage, scopeStatus, configured, repository };
    }
    if (scopeStatus === "unverified" && configured === true && isRepository(repository)) {
      return { ...withoutCoverage, scopeStatus, configured, repository };
    }
    throw new ControlScopeError();
  }
  if (configured !== true || !isRepository(repository) || !isTimestamp(lastVerifiedAt)) throw new ControlScopeError();
  const { checkpoint, lastWindow } = record(coverage);
  if (checkpoint !== null && !isTimestamp(checkpoint)) throw new ControlScopeError();
  const schedule = decodeCadence(cadence);
  const window = lastWindow === null ? null : decodeWindow(lastWindow);
  if (freshness !== "unknown" && freshness !== "unscheduled" && freshness !== "current" && freshness !== "stale") throw new ControlScopeError();
  if (checkpoint === null ? freshness !== "unknown" : schedule === null ? freshness !== "unscheduled" : freshness === "unscheduled") {
    throw new ControlScopeError();
  }
  return { ...base, cadence: schedule, configured, coverage: { checkpoint, lastWindow: window }, freshness,
    lastVerifiedAt, repository, scopeStatus };
}

export async function readRecordedCoverage(access: WorkspaceAccess, signal: AbortSignal) {
  if (access.role !== "operator" || access.workspaceId === "demo") throw new ControlScopeError();
  const response = await fetch("/api/connectors/github/coverage", { cache: "no-store", credentials: "same-origin", mode: "same-origin", signal });
  if (!response.ok) throw new ApiError(response.status);
  if (response.status !== 200) throw new ControlScopeError();
  let payload: unknown;
  try {
    payload = await response.json();
  } catch (failure) {
    if (!(failure instanceof SyntaxError)) throw failure;
    throw new ControlScopeError();
  }
  signal.throwIfAborted();
  return decodeCoverage(payload, access);
}
