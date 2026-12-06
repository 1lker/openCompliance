import { ApiError, type WorkspaceAccess } from "../api";
import { declaredContentType, sha256, type Classification } from "../evidence-documents/transport";
import { isProgramRecordId } from "../program-scope/transport";

export type TaskCheckResult = "passed" | "failed" | "insufficient_evidence";
export type TaskObservation = { label: string; detail: string; recordedAt: string };

/** A remediation task as its assignee reads it: what to fix, by when, and the check it names. */
export type AssignedTask = {
  id: string;
  title: string;
  sourceKind: string;
  status: "open" | "verified";
  dueOn: string | null;
  fixDocument: { id: string; version: number; title: string; uploadedThrough?: string } | null;
  checkDetail: { result: TaskCheckResult; description: string; observations: TaskObservation[] } | null;
};

/** The sources a recorded fix document closes; automated sources close by a later passing run, vendor findings by a decision. */
export function closesByFixDocument(task: AssignedTask): boolean {
  return task.sourceKind === "review_disposition" || task.sourceKind === "external_finding";
}

class TaskShapeError extends Error {}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new TaskShapeError();
  return value as Record<string, unknown>;
}

function text(value: unknown): string {
  if (typeof value !== "string") throw new TaskShapeError();
  return value;
}

function decodeCheck(value: unknown): AssignedTask["checkDetail"] {
  if (value === null || value === undefined) return null;
  const check = record(value);
  const result = check.result;
  if (result !== "passed" && result !== "failed" && result !== "insufficient_evidence") throw new TaskShapeError();
  if (!Array.isArray(check.observations)) throw new TaskShapeError();
  return {
    result,
    description: text(check.description),
    observations: check.observations.map((item) => {
      const observation = record(item);
      return { label: text(observation.label), detail: text(observation.detail), recordedAt: text(observation.recordedAt) };
    }),
  };
}

function decodeFixDocument(value: unknown): AssignedTask["fixDocument"] {
  if (value === null || value === undefined) return null;
  const document = record(value);
  if (typeof document.version !== "number") throw new TaskShapeError();
  const { uploadedThrough } = document;
  if (uploadedThrough !== undefined && (typeof uploadedThrough !== "string" || uploadedThrough.trim() === "")) {
    throw new TaskShapeError();
  }
  return {
    id: text(document.id),
    version: document.version,
    title: text(document.title),
    ...(uploadedThrough !== undefined ? { uploadedThrough } : {}),
  };
}

export function decodeTask(value: unknown, id: string): AssignedTask {
  const task = record(value);
  if (task.id !== id || (task.status !== "open" && task.status !== "verified")) throw new TaskShapeError();
  return {
    id,
    title: text(task.title),
    sourceKind: text(task.sourceKind),
    status: task.status,
    dueOn: typeof task.dueOn === "string" ? task.dueOn : null,
    fixDocument: decodeFixDocument(task.fixDocument),
    checkDetail: decodeCheck(task.checkDetail),
  };
}

function taskPath(id: string, action?: string) {
  return `/api/remediations/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;
}

async function answer(response: Response): Promise<unknown> {
  if (!response.ok) throw new ApiError(response.status);
  return response.json();
}

/** The task assigned to the member, with the check it names. */
export async function readAssignedTask(id: string, signal: AbortSignal): Promise<AssignedTask> {
  const response = await fetch(taskPath(id), { cache: "no-store", credentials: "same-origin", mode: "same-origin", signal });
  return decodeTask(await answer(response), id);
}

/**
 * Uploads the fix document to the task, then records it as the fix. Each step has its own request ID, so a retry after a
 * refusal reuses the stored document.
 */
export async function recordTaskFix(access: WorkspaceAccess, task: AssignedTask,
  upload: { file: File; title: string; classification: Classification; requestId: string }, signal: AbortSignal) {
  const bytes = await upload.file.arrayBuffer();
  const params = new URLSearchParams({ workspaceId: access.workspaceId, memberId: access.memberId, requestId: upload.requestId,
    title: upload.title, classification: upload.classification, fileName: upload.file.name, sha256: await sha256(bytes) });
  const stored = record(await answer(await fetch(`${taskPath(task.id, "documents")}?${params}`, {
    method: "POST", cache: "no-store", credentials: "same-origin", mode: "same-origin",
    headers: { "Content-Type": declaredContentType(upload.file) || "application/octet-stream" }, body: bytes, signal,
  })));
  const documentId = record(stored.document).id;
  const version = record(stored.version).version;
  if (!isProgramRecordId(documentId) || typeof version !== "number") throw new TaskShapeError();
  const fixed = await answer(await fetch(taskPath(task.id, "fix"), {
    method: "POST", cache: "no-store", credentials: "same-origin", mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, documentId, documentVersion: version }),
    signal,
  }));
  return decodeTask(fixed, task.id);
}
