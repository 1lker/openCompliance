import { ApiError, type WorkspaceAccess } from "../api";
import { declaredContentType, sha256, type Classification } from "../evidence-documents/transport";
import { isProgramRecordId } from "../program-scope/transport";
import type { PersonRecord } from "../ui/Person";

export type TaskCheckResult = "passed" | "failed" | "insufficient_evidence";
export type TaskObservation = { label: string; detail: string; recordedAt: string };
export type TaskFixDocument = { id: string; version: number; title: string; uploadedThrough?: string };
export type TaskHistoryKind = "assigned" | "fixed" | "returned" | "verified";

export type TaskHistoryEntry = {
  kind: TaskHistoryKind;
  actor: PersonRecord | null;
  owner: PersonRecord | null;
  recordedAt: string;
  note: string | null;
  fixDocument: TaskFixDocument | null;
};

/**
 * A remediation task opened from My work: its source, current state, recorded fix, verification,
 * optional check details, and full history including returned fixes and send-back reasons.
 */
export type MyWorkRemediationTask = {
  id: string;
  title: string;
  sourceKind: string;
  sourceId: string | null;
  status: "open" | "fixed" | "verified";
  closedBy: "run" | "evidence" | "decision" | null;
  checkId: string | null;
  owner: PersonRecord | null;
  dueOn: string | null;
  overdue: boolean;
  fixDocument: TaskFixDocument | null;
  fixedAt: string | null;
  fixedBy: PersonRecord | null;
  selfVerified: boolean;
  fixerMayVerify: boolean;
  verifiedAt: string | null;
  verifiedBy: PersonRecord | null;
  checkDetail: { result: TaskCheckResult; description: string; observations: TaskObservation[] } | null;
  history: TaskHistoryEntry[];
};

/** Maximum characters accepted for a send-back reason (matches API `control_register::TEXT_MAX`). */
export const SEND_BACK_REASON_MAX = 2000;

/** The sources a recorded fix document closes; automated sources close by a passing run, vendor findings by decision. */
export function closesByFixDocument(task: MyWorkRemediationTask): boolean {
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

function optionalText(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return text(value);
}

function decodePerson(value: unknown): PersonRecord | null {
  if (value === null || value === undefined) return null;
  const person = record(value);
  if (typeof person.active !== "boolean") throw new TaskShapeError();
  return { id: text(person.id), displayName: text(person.displayName), active: person.active };
}

function decodeFixDocument(value: unknown): TaskFixDocument | null {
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

function decodeCheck(value: unknown): MyWorkRemediationTask["checkDetail"] {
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

const historyKinds: readonly TaskHistoryKind[] = ["assigned", "fixed", "returned", "verified"];

function decodeHistory(value: unknown): TaskHistoryEntry[] {
  if (value === null || value === undefined) return [];
  if (!Array.isArray(value)) throw new TaskShapeError();
  return value.map((item) => {
    const entry = record(item);
    const kind = historyKinds.find((candidate) => candidate === entry.kind);
    if (!kind) throw new TaskShapeError();
    return {
      kind,
      actor: decodePerson(entry.actor),
      owner: decodePerson(entry.owner),
      recordedAt: text(entry.recordedAt),
      note: optionalText(entry.note),
      fixDocument: decodeFixDocument(entry.fixDocument),
    };
  });
}

const closures = ["run", "evidence", "decision"] as const;

export function decodeMyWorkTask(value: unknown, id: string): MyWorkRemediationTask {
  const task = record(value);
  if (task.id !== id || (task.status !== "open" && task.status !== "fixed" && task.status !== "verified")) {
    throw new TaskShapeError();
  }
  return {
    id,
    title: text(task.title),
    sourceKind: text(task.sourceKind),
    sourceId: optionalText(task.sourceId),
    status: task.status,
    closedBy: closures.find((closure) => closure === task.closedBy) ?? null,
    checkId: optionalText(task.checkId),
    owner: decodePerson(task.owner),
    dueOn: typeof task.dueOn === "string" ? task.dueOn : null,
    overdue: task.overdue === true,
    fixDocument: decodeFixDocument(task.fixDocument),
    fixedAt: optionalText(task.fixedAt),
    fixedBy: decodePerson(task.fixedBy),
    selfVerified: task.selfVerified === true,
    fixerMayVerify: task.fixerMayVerify === true,
    verifiedAt: optionalText(task.verifiedAt),
    verifiedBy: decodePerson(task.verifiedBy),
    checkDetail: decodeCheck(task.checkDetail),
    history: decodeHistory(task.history),
  };
}

function taskPath(id: string, action?: string) {
  return `/api/remediations/${encodeURIComponent(id)}${action ? `/${action}` : ""}`;
}

async function answer(response: Response): Promise<unknown> {
  if (!response.ok) throw new ApiError(response.status);
  return response.json();
}

/** Reads a remediation task by ID for the signed-in member. */
export async function readMyWorkTask(id: string, signal: AbortSignal): Promise<MyWorkRemediationTask> {
  const response = await fetch(taskPath(id), { cache: "no-store", credentials: "same-origin", mode: "same-origin", signal });
  return decodeMyWorkTask(await answer(response), id);
}

/**
 * Uploads a fix document to the task and records it as the fix (initial or replacement).
 * Reusing `requestId` on retry after a refusal reuses the stored document.
 */
export async function recordMyWorkTaskFix(
  access: WorkspaceAccess,
  taskId: string,
  upload: { file: File; title: string; classification: Classification; requestId: string },
  signal: AbortSignal,
): Promise<MyWorkRemediationTask> {
  const bytes = await upload.file.arrayBuffer();
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: upload.requestId,
    title: upload.title,
    classification: upload.classification,
    fileName: upload.file.name,
    sha256: await sha256(bytes),
  });
  const stored = record(await answer(await fetch(`${taskPath(taskId, "documents")}?${params}`, {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": declaredContentType(upload.file) || "application/octet-stream" },
    body: bytes,
    signal,
  })));
  const documentId = record(stored.document).id;
  const version = record(stored.version).version;
  if (!isProgramRecordId(documentId) || typeof version !== "number") throw new TaskShapeError();
  const fixed = await answer(await fetch(taskPath(taskId, "fix"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, documentId, documentVersion: version }),
    signal,
  }));
  return decodeMyWorkTask(fixed, taskId);
}

/** Verifies the recorded fix on a task, closing it. */
export async function verifyMyWorkTaskFix(
  access: WorkspaceAccess,
  taskId: string,
  signal: AbortSignal,
): Promise<MyWorkRemediationTask> {
  const verified = await answer(await fetch(taskPath(taskId, "verify"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    signal,
  }));
  return decodeMyWorkTask(verified, taskId);
}

/** Sends a recorded fix back to the assignee with a required reason; the task reopens and keeps history. */
export async function sendBackMyWorkTaskFix(
  access: WorkspaceAccess,
  taskId: string,
  reason: string,
  signal: AbortSignal,
): Promise<MyWorkRemediationTask> {
  const returned = await answer(await fetch(taskPath(taskId, "send-back"), {
    method: "POST",
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, reason }),
    signal,
  }));
  return decodeMyWorkTask(returned, taskId);
}
