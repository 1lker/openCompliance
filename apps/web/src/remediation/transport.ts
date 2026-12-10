import { loadSession, type WorkspaceAccess } from "../api";
import { ApiError, readApiError } from "../shared/apiError";
import { PAGE_WALK_BATCH_PAGES, walkPages } from "../shared/pagedWalk";
import {
  REMEDIATION_LOOKUP_TIMEOUT_MS,
  REQUEST_TIMEOUT_MS,
  SESSION_TIMEOUT_MS,
} from "../shared/timeouts";
import {
  isScheduleSummary,
  normalizeRemediationTask,
  parseRemediationPage,
} from "./decoders";
import type {
  AssignRemediationRequest,
  RemediationLookupResult,
  RemediationPage,
  RemediationTask,
  ScheduleRun,
  ScheduleRunsLookupResult,
  VerifyRemediationRequest,
} from "./types";

const remediationPath = "/api/remediations/github";
const schedulePath = "/api/connectors/github/schedule";
export const remediationScanBatchPages = PAGE_WALK_BATCH_PAGES;
export {
  REMEDIATION_LOOKUP_TIMEOUT_MS as defaultLookupTimeoutMs,
  REQUEST_TIMEOUT_MS as defaultMutationTimeoutMs,
  SESSION_TIMEOUT_MS as defaultSessionTimeoutMs,
} from "../shared/timeouts";
export { ApiError as RemediationApiError, readErrorCode } from "../shared/apiError";

export class RemediationTimeoutError extends Error {
  constructor(message = "GitHub remediation request timed out.") {
    super(message);
    this.name = "RemediationTimeoutError";
  }
}

function resolveRequestTimeoutMs(defaultMs: number, explicitMs?: number): number {
  if (typeof explicitMs === "number" && Number.isFinite(explicitMs) && explicitMs > 0) {
    return explicitMs;
  }
  if (typeof window !== "undefined") {
    const override = window.__OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__;
    if (typeof override === "number" && Number.isFinite(override) && override > 0) {
      return override;
    }
  }
  return defaultMs;
}

/**
 * Runs `operation` with an internal per-request timeout `AbortController` kept
 * strictly separate from `callerSignal` (component unmount or slot replacement).
 */
export async function withRequestTimeout<T>(
  callerSignal: AbortSignal | undefined,
  defaultTimeoutMs: number,
  explicitTimeoutMs: number | undefined,
  operation: (fetchSignal: AbortSignal) => Promise<T>,
): Promise<T> {
  if (callerSignal?.aborted) {
    throw callerSignal.reason ?? new DOMException("The operation was aborted.", "AbortError");
  }
  const timeoutMs = resolveRequestTimeoutMs(defaultTimeoutMs, explicitTimeoutMs);
  const timeoutController = new AbortController();
  const timer = globalThis.setTimeout(() => {
    timeoutController.abort(new RemediationTimeoutError());
  }, timeoutMs);
  const fetchSignal = callerSignal
    ? AbortSignal.any([callerSignal, timeoutController.signal])
    : timeoutController.signal;

  try {
    return await operation(fetchSignal);
  } catch (error) {
    if (callerSignal?.aborted) {
      throw error;
    }
    if (timeoutController.signal.aborted) {
      throw new RemediationTimeoutError();
    }
    throw error;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export async function revalidateRemediationSession(
  signal?: AbortSignal,
  options?: { timeoutMs?: number },
): Promise<WorkspaceAccess> {
  return withRequestTimeout(
    signal,
    SESSION_TIMEOUT_MS,
    options?.timeoutMs,
    (fetchSignal) => loadSession(fetchSignal),
  );
}

async function fetchRemediationPage(
  fetchSignal: AbortSignal,
  before?: string,
): Promise<RemediationPage | null> {
  const path = before
    ? `${remediationPath}?${new URLSearchParams({ before })}`
    : remediationPath;
  const response = await fetch(path, { signal: fetchSignal, cache: "no-store" });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw await readApiError(response);
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return null;
  const payload: unknown = await response.json();
  const parsed = parseRemediationPage(payload);
  if (!parsed) {
    throw new Error("Invalid GitHub remediation response");
  }
  return parsed;
}

export async function loadRemediationPage(
  signal?: AbortSignal,
  before?: string,
  options?: { timeoutMs?: number },
): Promise<RemediationPage | null> {
  return withRequestTimeout(
    signal,
    REMEDIATION_LOOKUP_TIMEOUT_MS,
    options?.timeoutMs,
    (fetchSignal) => fetchRemediationPage(fetchSignal, before),
  );
}

export async function findRemediationForCheck(
  checkId: string,
  workspaceId: string,
  memberId: string,
  signal?: AbortSignal,
  options?: { startBefore?: string; maxPages?: number; timeoutMs?: number },
): Promise<RemediationLookupResult> {
  const walk = await walkPages<RemediationLookupResult>({
    startCursor: options?.startBefore ?? null,
    maxPages: options?.maxPages ?? remediationScanBatchPages,
    signal,
    runWithTimeout: (callerSignal, operation) => withRequestTimeout(
      callerSignal,
      REMEDIATION_LOOKUP_TIMEOUT_MS,
      options?.timeoutMs,
      operation,
    ),
    visitPage: async (cursor, walkSignal) => {
      const page = await fetchRemediationPage(walkSignal, cursor ?? undefined);
      if (page === null) {
        return { kind: "stop", value: { status: "unavailable" } };
      }
      if (page.workspaceId !== workspaceId || page.memberId !== memberId) {
        return { kind: "stop", value: { status: "scope_mismatch" } };
      }
      const match = page.tasks.find((task) => task.failureCheckId === checkId);
      if (match) {
        return { kind: "stop", value: { status: "found", task: match } };
      }
      return { kind: "next", nextCursor: page.nextBefore || null };
    },
  });

  if (walk.kind === "stopped") return walk.value;
  if (walk.kind === "bound_reached" && walk.nextCursor) {
    return { status: "incomplete", nextBefore: walk.nextCursor };
  }
  return { status: "absent" };
}

export async function loadScheduleRuns(
  workspaceId: string,
  memberId: string,
  signal?: AbortSignal,
  options?: { startBefore?: string; maxPages?: number; timeoutMs?: number },
): Promise<ScheduleRunsLookupResult> {
  const collected: ScheduleRun[] = [];
  const seen = new Set<string>();

  const walk = await walkPages<ScheduleRunsLookupResult>({
    startCursor: options?.startBefore ?? null,
    maxPages: options?.maxPages ?? remediationScanBatchPages,
    signal,
    runWithTimeout: (callerSignal, operation) => withRequestTimeout(
      callerSignal,
      REMEDIATION_LOOKUP_TIMEOUT_MS,
      options?.timeoutMs,
      operation,
    ),
    visitPage: async (cursor, walkSignal) => {
      const path = cursor
        ? `${schedulePath}?${new URLSearchParams({ before: cursor })}`
        : schedulePath;
      const response = await fetch(path, { signal: walkSignal, cache: "no-store" });
      if (response.status === 404) {
        return { kind: "stop", value: { status: "unavailable" } };
      }
      if (!response.ok) {
        throw await readApiError(response);
      }
      const contentType = response.headers.get("content-type") ?? "";
      if (!contentType.includes("application/json")) {
        return { kind: "stop", value: { status: "unavailable" } };
      }
      const payload: unknown = await response.json();
      if (!isScheduleSummary(payload)) {
        throw new Error("Invalid GitHub schedule summary");
      }
      if (payload.workspaceId !== workspaceId || payload.memberId !== memberId) {
        return { kind: "stop", value: { status: "scope_mismatch" } };
      }
      for (const run of payload.runs) {
        if (!seen.has(run.id)) {
          seen.add(run.id);
          collected.push(run);
        }
      }
      return { kind: "next", nextCursor: payload.nextBefore || null };
    },
  });

  if (walk.kind === "stopped") return walk.value;
  return {
    status: "ready",
    runs: collected,
    complete: walk.kind === "complete" || walk.nextCursor === null,
    nextBefore: walk.kind === "bound_reached" ? walk.nextCursor : null,
  };
}

export async function assignRemediation(
  request: AssignRemediationRequest,
  signal?: AbortSignal,
  options?: { timeoutMs?: number },
): Promise<RemediationTask> {
  return withRequestTimeout(
    signal,
    REQUEST_TIMEOUT_MS,
    options?.timeoutMs,
    async (fetchSignal) => {
      const response = await fetch(remediationPath, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
        signal: fetchSignal,
        cache: "no-store",
      });
      if (!response.ok) {
        throw await readApiError(response);
      }
      const contentType = response.headers.get("content-type") ?? "";
      if (!contentType.includes("application/json")) {
        throw new ApiError(404, "not_found");
      }
      const payload: unknown = await response.json();
      const parsed = normalizeRemediationTask(payload);
      if (!parsed) {
        throw new Error("Invalid GitHub remediation task");
      }
      return parsed;
    },
  );
}

export async function verifyRemediation(
  taskId: string,
  request: VerifyRemediationRequest,
  signal?: AbortSignal,
  options?: { timeoutMs?: number },
): Promise<RemediationTask> {
  return withRequestTimeout(
    signal,
    REQUEST_TIMEOUT_MS,
    options?.timeoutMs,
    async (fetchSignal) => {
      const response = await fetch(`${remediationPath}/${encodeURIComponent(taskId)}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
        signal: fetchSignal,
        cache: "no-store",
      });
      if (!response.ok) {
        throw await readApiError(response);
      }
      const contentType = response.headers.get("content-type") ?? "";
      if (!contentType.includes("application/json")) {
        throw new ApiError(404, "not_found");
      }
      const payload: unknown = await response.json();
      const parsed = normalizeRemediationTask(payload);
      if (!parsed) {
        throw new Error("Invalid GitHub remediation task");
      }
      return parsed;
    },
  );
}
