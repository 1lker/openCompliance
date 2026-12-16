import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { readApiError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";

type Schemas = components["schemas"];
export type AdHocTask = Schemas["AdHocTask"];
export type AdHocRepeat = Schemas["AdHocRepeat"];

/** Every repeat, in the order the form offers them. */
export const adHocRepeats: readonly AdHocRepeat[] = ["none", "weekly", "monthly", "quarterly", "yearly"];
export const repeatLabels: Record<AdHocRepeat, string> = {
  none: "Does not repeat",
  weekly: "Every week",
  monthly: "Every month",
  quarterly: "Every quarter",
  yearly: "Every year",
};

/** What a member writes on a task; the owner and due date are required, details are optional. */
export type AdHocTaskFields = {
  title: string;
  details: string;
  ownerMemberId: string;
  dueOn: string;
  repeat: AdHocRepeat;
};

const tasksPath = "/api/work-items/ad-hoc";

function taskPath(id: string, action?: "complete" | "not-relevant"): string {
  const base = `${tasksPath}/${encodeURIComponent(id)}`;
  return action ? `${base}/${action}` : base;
}

function decodeTask(payload: unknown, expectedId?: string): AdHocTask {
  if (!isRecord(payload) || typeof payload.id !== "string" || typeof payload.title !== "string"
    || (expectedId !== undefined && payload.id !== expectedId)) {
    throw new Error("Unexpected task response");
  }
  return payload as unknown as AdHocTask;
}

async function send(path: string, method: "POST" | "PUT", body: object, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(path, {
    method,
    cache: "no-store",
    credentials: "same-origin",
    mode: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) throw await readApiError(response);
  return response.json().catch(() => undefined);
}

function written(fields: AdHocTaskFields) {
  const details = fields.details.trim();
  return {
    title: fields.title.trim(),
    ...(details ? { details } : {}),
    ownerMemberId: fields.ownerMemberId,
    dueOn: fields.dueOn,
    repeat: fields.repeat,
  };
}

export async function readAdHocTask(id: string, signal: AbortSignal): Promise<AdHocTask> {
  const response = await fetch(taskPath(id), { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  return decodeTask(await response.json().catch(() => undefined), id);
}

/** Creates a task; a retry with the same `requestId` returns the task the first attempt created. */
export async function createAdHocTask(
  access: WorkspaceAccess,
  requestId: string,
  fields: AdHocTaskFields,
  signal: AbortSignal,
): Promise<AdHocTask> {
  return decodeTask(await send(tasksPath, "POST", {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...written(fields),
  }, signal));
}

/** Edits a task as read at `expectedVersion`; a task changed since answers 409. */
export async function updateAdHocTask(
  access: WorkspaceAccess,
  id: string,
  expectedVersion: number,
  fields: AdHocTaskFields,
  signal: AbortSignal,
): Promise<AdHocTask> {
  return decodeTask(await send(taskPath(id), "PUT", {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedVersion,
    ...written(fields),
  }, signal), id);
}

export async function completeAdHocTask(
  access: WorkspaceAccess,
  id: string,
  note: string,
  signal: AbortSignal,
): Promise<AdHocTask> {
  const trimmed = note.trim();
  return decodeTask(await send(taskPath(id, "complete"), "POST", {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    ...(trimmed ? { note: trimmed } : {}),
  }, signal), id);
}

export async function markAdHocTaskNotRelevant(
  access: WorkspaceAccess,
  id: string,
  justification: string,
  signal: AbortSignal,
): Promise<AdHocTask> {
  return decodeTask(await send(taskPath(id, "not-relevant"), "POST", {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    justification,
  }, signal), id);
}
