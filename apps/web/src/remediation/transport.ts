import { loadSession, type WorkspaceAccess } from "../api";
import { ApiError, readApiError } from "../shared/apiError";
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
  ScheduleSummary,
  VerifyRemediationRequest,
} from "./types";

const remediationPath = "/api/remediations/github";
const schedulePath = "/api/connectors/github/schedule";
export const remediationScanBatchPages = 5;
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

export async function loadRemediationPage(
  signal?: AbortSignal,
  before?: string,
  options?: { timeoutMs?: number },
): Promise<RemediationPage | null> {
  const path = before
    ? `${remediationPath}?${new URLSearchParams({ before })}`
    : remediationPath;
  return withRequestTimeout(
    signal,
    REMEDIATION_LOOKUP_TIMEOUT_MS,
    options?.timeoutMs,
    async (fetchSignal) => {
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
    },
  );
}

export async function findRemediationForCheck(
  checkId: string,
  workspaceId: string,
  memberId: string,
  signal?: AbortSignal,
  options?: { startBefore?: string; maxPages?: number; timeoutMs?: number },
): Promise<RemediationLookupResult> {
  const maxPages = options?.maxPages ?? remediationScanBatchPages;
  let cursor = options?.startBefore;

  for (let step = 0; step < maxPages; step += 1) {
    const page = await loadRemediationPage(signal, cursor, { timeoutMs: options?.timeoutMs });
    if (page === null) {
      return { status: "unavailable" };
    }
    if (page.workspaceId !== workspaceId || page.memberId !== memberId) {
      return { status: "scope_mismatch" };
    }
    const match = page.tasks.find((task) => task.failureCheckId === checkId);
    if (match) {
      return { status: "found", task: match };
    }
    if (!page.nextBefore) {
      return { status: "absent" };
    }
    cursor = page.nextBefore;
  }

  return cursor
    ? { status: "incomplete", nextBefore: cursor }
    : { status: "absent" };
}

export async function loadScheduleRuns(
  workspaceId: string,
  memberId: string,
  signal?: AbortSignal,
  options?: { startBefore?: string; maxPages?: number; timeoutMs?: number },
): Promise<ScheduleRunsLookupResult> {
  const maxPages = options?.maxPages ?? remediationScanBatchPages;
  let cursor = options?.startBefore;
  const collected: ScheduleRun[] = [];
  const seen = new Set<string>();

  for (let step = 0; step < maxPages; step += 1) {
    const path = cursor
      ? `${schedulePath}?${new URLSearchParams({ before: cursor })}`
      : schedulePath;
    const pageResult = await withRequestTimeout<
      { kind: "unavailable" } | { kind: "summary"; summary: ScheduleSummary }
    >(
      signal,
      REMEDIATION_LOOKUP_TIMEOUT_MS,
      options?.timeoutMs,
      async (fetchSignal) => {
        const response = await fetch(path, { signal: fetchSignal, cache: "no-store" });
        if (response.status === 404) {
          return { kind: "unavailable" };
        }
        if (!response.ok) {
          throw await readApiError(response);
        }
        const contentType = response.headers.get("content-type") ?? "";
        if (!contentType.includes("application/json")) {
          return { kind: "unavailable" };
        }
        const payload: unknown = await response.json();
        if (!isScheduleSummary(payload)) {
          throw new Error("Invalid GitHub schedule summary");
        }
        return { kind: "summary", summary: payload };
      },
    );

    if (pageResult.kind === "unavailable") {
      return { status: "unavailable" };
    }
    const payload = pageResult.summary;
    if (payload.workspaceId !== workspaceId || payload.memberId !== memberId) {
      return { status: "scope_mismatch" };
    }
    for (const run of payload.runs) {
      if (!seen.has(run.id)) {
        seen.add(run.id);
        collected.push(run);
      }
    }
    if (!payload.nextBefore) {
      return { status: "ready", runs: collected, complete: true, nextBefore: null };
    }
    cursor = payload.nextBefore;
  }

  return {
    status: "ready",
    runs: collected,
    complete: cursor === undefined,
    nextBefore: cursor ?? null,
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
