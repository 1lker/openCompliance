import { isRecord, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import {
  defaultLookupTimeoutMs,
  defaultMutationTimeoutMs,
  readErrorCode,
  RemediationApiError,
  withRequestTimeout,
} from "../remediation/transport";

export type RemediationTask = components["schemas"]["RemediationTask"];

const tasksPath = "/api/remediations";

async function json(response: Response): Promise<unknown> {
  if (!response.ok) throw new RemediationApiError(response.status, await readErrorCode(response));
  return response.json();
}

function isTask(value: unknown): value is RemediationTask {
  return isRecord(value) && typeof value.id === "string" && typeof value.checkId === "string"
    && (value.status === "open" || value.status === "verified") && typeof value.unowned === "boolean";
}

/** The task recorded for one failed check, or null when none is. */
export async function loadCheckTask(checkId: string, signal?: AbortSignal): Promise<RemediationTask | null> {
  return withRequestTimeout(signal, defaultLookupTimeoutMs, undefined, async (fetchSignal) => {
    const body = await json(await fetch(`${tasksPath}?checkId=${encodeURIComponent(checkId)}`, {
      signal: fetchSignal, cache: "no-store",
    }));
    if (!isRecord(body) || !Array.isArray(body.tasks) || !body.tasks.every(isTask)) {
      throw new RemediationApiError(500);
    }
    return body.tasks[0] ?? null;
  });
}

async function post(path: string, payload: Record<string, unknown>, signal?: AbortSignal): Promise<RemediationTask> {
  return withRequestTimeout(signal, defaultMutationTimeoutMs, undefined, async (fetchSignal) => {
    const body = await json(await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: fetchSignal,
    }));
    if (!isTask(body)) throw new RemediationApiError(500);
    return body;
  });
}

export function assignTask(
  access: WorkspaceAccess,
  input: { requestId: string; checkId: string; ownerMemberId: string; dueOn: string },
  signal?: AbortSignal,
): Promise<RemediationTask> {
  return post(tasksPath, { workspaceId: access.workspaceId, memberId: access.memberId, ...input }, signal);
}

export function recordProof(
  access: WorkspaceAccess,
  taskId: string,
  proofCheckId: string,
  signal?: AbortSignal,
): Promise<RemediationTask> {
  return post(`${tasksPath}/${encodeURIComponent(taskId)}/proof`,
    { workspaceId: access.workspaceId, memberId: access.memberId, proofCheckId }, signal);
}
