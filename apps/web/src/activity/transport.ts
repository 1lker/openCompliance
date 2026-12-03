import { ApiError, decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components, paths } from "../generated/schema";
import { sameAccess } from "../workspace-session/selectors";
import { controlEventLabels } from "./controlEventLabels";

export type ActivityEvent = components["schemas"]["ActivityEvent"];
type ActivityPage = paths["/api/workspace/activity"]["get"]["responses"][200]["content"]["application/json"];

export class ActivityScopeError extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPositiveId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function isTargetId(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && value !== "." && value !== ".."
    && (/^[a-zA-Z0-9_.-]{1,256}$/.test(value) || /^sha256:[0-9a-f]{64}$/.test(value)));
}

function decodeControlTarget(kind: string, { controlId, controlRevision }: Record<string, unknown>): Pick<ActivityEvent, "controlId" | "controlRevision"> {
  if (!controlEventLabels.has(kind)) {
    if ((controlId === undefined && controlRevision === undefined) || (controlId === null && controlRevision === null)) {
      return { controlId: null, controlRevision: null };
    }
  } else if (isPositiveId(controlId) && typeof controlRevision === "number"
    && Number.isInteger(controlRevision) && controlRevision > 0 && controlRevision <= 2147483647) {
    return { controlId, controlRevision };
  }
  throw new Error("Invalid activity control target");
}

function decodeEvent(value: unknown): ActivityEvent {
  if (!isRecord(value)) throw new Error("Invalid activity event");
  const { id, recordedAt, kind, memberId, checkId, externalFindingId, auditEngagementId, auditItemId } = value;
  if (!isPositiveId(id) || typeof recordedAt !== "string" || !Number.isFinite(Date.parse(recordedAt))
    || typeof kind !== "string" || typeof memberId !== "string" || !/^[a-z0-9_-]{1,64}$/.test(memberId)
    || !isTargetId(checkId) || !isTargetId(externalFindingId) || !isTargetId(auditEngagementId) || !isTargetId(auditItemId)) {
    throw new Error("Invalid activity event");
  }
  const control = decodeControlTarget(kind, value);
  if (control.controlId !== null && [checkId, externalFindingId, auditEngagementId, auditItemId].some((target) => target !== null)) {
    throw new Error("Invalid activity control target");
  }
  return { id, recordedAt, kind, memberId, checkId, externalFindingId, auditEngagementId, auditItemId, ...control };
}

export async function listActivity(access: WorkspaceAccess, before: string | null, signal: AbortSignal): Promise<ActivityPage> {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const response = await fetch(`/api/workspace/activity${query}`, {
    cache: "no-store",
    signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
  });
  if (!response.ok) throw new ApiError(response.status);
  const body = await response.text();
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    throw new ActivityScopeError();
  }
  if (!isRecord(payload)) throw new ActivityScopeError();
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new ActivityScopeError();
  }
  if (!sameAccess(access, responseAccess)) throw new ActivityScopeError();
  if (!Array.isArray(payload.events) || payload.events.length > 30) throw new Error("Invalid activity page");
  const events = payload.events.map(decodeEvent);
  let upperBound = before === null ? null : BigInt(before);
  for (const event of events) {
    const id = BigInt(event.id);
    if (upperBound !== null && id >= upperBound) throw new Error("Invalid activity order");
    upperBound = id;
  }
  const { nextBefore } = payload;
  if (nextBefore !== null && (!isPositiveId(nextBefore) || nextBefore !== events.at(-1)?.id)) {
    throw new Error("Invalid activity cursor");
  }
  return { access: responseAccess, events, nextBefore };
}
