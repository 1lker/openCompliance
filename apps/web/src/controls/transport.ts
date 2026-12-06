import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { isPersonOf, type OptionalPeople } from "../people/personRecord";
import { isEvidenceType, type EvidenceTypeFilter } from "./evidenceType";
import type { ReviewFilter } from "./reviewFilter";

type ControlsEndpoint = paths["/api/controls"];
type RevisionsEndpoint = paths["/api/controls/{id}/revisions"];
/** `owner` and `revisedBy` are absent from older releases, which send only the member IDs. */
export type Control = OptionalPeople<components["schemas"]["Control"], "owner" | "revisedBy"> & {
  externalCode?: string | null;
};
export type ControlPage = Omit<ControlsEndpoint["get"]["responses"][200]["content"]["application/json"], "controls">
  & { controls: Control[] };
export type ControlDefinition = components["schemas"]["ControlDefinition"];
export type ControlWriteResult = { status: 200 | 201; control: Control };
type CreateControl = ControlsEndpoint["post"]["requestBody"]["content"]["application/json"];
type ReviseControl = RevisionsEndpoint["post"]["requestBody"]["content"]["application/json"];
type ControlHistoryPage = Omit<RevisionsEndpoint["get"]["responses"][200]["content"]["application/json"], "revisions">
  & { revisions: Control[] };
const controlsPath = "/api/controls";
/** Upper bound for one control request, matching the control views' existing bound. */
export const CONTROL_REQUEST_TIMEOUT_MS = 10_000;

export class ControlScopeError extends Error {}

export class ControlApiError extends ApiError {
  constructor(status: number, readonly code?: string, readonly payload?: unknown) {
    super(status);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

export function isControlDate(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith("0000")) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().startsWith(`${value}T`);
}

export async function requestControlPayload(path: string, access: WorkspaceAccess, options: RequestInit) {
  return (await requestControlResponse(path, access, options)).payload;
}

export async function requestControlResponse(path: string, access: WorkspaceAccess, options: RequestInit) {
  return requestWorkspaceRoleResponse(path, access, "operator", options);
}

export async function requestWorkspaceRoleResponse(path: string, access: WorkspaceAccess,
  role: "operator" | "participant", options: RequestInit) {
  if (access.role !== role) throw new ControlScopeError();
  const { payload, status } = await request(path, options);
  requireScope(payload, access, role);
  return { payload, status };
}

function isControl(value: unknown): value is Control {
  return isRecord(value) && isId(value.id) && typeof value.title === "string"
    && typeof value.objective === "string" && typeof value.scope === "string"
    && isValidMemberId(value.ownerMemberId) && typeof value.ownerActive === "boolean"
    && (value.applicability === "applicable" || value.applicability === "excluded")
    && (value.applicabilityRationale == null || typeof value.applicabilityRationale === "string")
    && isControlDate(value.nextReviewOn) && isValidMemberId(value.createdByMemberId)
    && typeof value.createdAt === "string" && Number.isFinite(Date.parse(value.createdAt))
    && typeof value.revision === "number" && Number.isSafeInteger(value.revision) && value.revision > 0
    && typeof value.revisedAt === "string" && Number.isFinite(Date.parse(value.revisedAt))
    && isValidMemberId(value.revisedByMemberId)
    && (value.revisedBy === undefined || isPersonOf(value.revisedBy, value.revisedByMemberId))
    && (value.evidenceAssignee == null
      || isPersonOf(value.evidenceAssignee, typeof value.evidenceAssigneeMemberId === "string" ? value.evidenceAssigneeMemberId : null))
    && (value.evidenceCadence == null || isEvidenceType(value.evidenceCadence))
    && (value.automatedRule == null || typeof value.automatedRule === "string")
    && (value.externalCode == null || typeof value.externalCode === "string")
    && (value.reviewDueOn == null || isControlDate(value.reviewDueOn))
    && (value.reviewIntervalMonths == null
      || (typeof value.reviewIntervalMonths === "number" && Number.isSafeInteger(value.reviewIntervalMonths)
        && value.reviewIntervalMonths > 0));
}

function requireScope(payload: unknown, access: WorkspaceAccess, role: "operator" | "participant" = "operator"): asserts payload is Record<string, unknown> {
  if (!isRecord(payload) || !isRecord(payload.access) || access.role !== role
    || payload.access.workspaceId !== access.workspaceId || payload.access.memberId !== access.memberId
    || payload.access.role !== role) {
    throw new ControlScopeError();
  }
}

async function request(path: string, options: RequestInit): Promise<{ payload: unknown; status: number }> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(response.status, isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined, payload);
  }
  return { payload, status: response.status };
}

export async function listControls(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
  evidenceType?: EvidenceTypeFilter,
  reviewFilter?: ReviewFilter,
): Promise<ControlPage> {
  const query = new URLSearchParams();
  if (before) query.set("before", before);
  if (evidenceType) query.set("evidenceCadence", evidenceType);
  if (reviewFilter) {
    query.set("owner", reviewFilter.owner);
    query.set("review", reviewFilter.review);
  }
  const path = query.size ? `${controlsPath}?${query}` : controlsPath;
  const { payload } = await request(path, { signal });
  requireScope(payload, access);
  const { controls, nextBefore } = payload;
  if (!Array.isArray(controls) || !controls.every(isControl) || (nextBefore !== null && !isId(nextBefore))) {
    throw new Error("Invalid control page");
  }
  return { access, controls, nextBefore };
}

export async function createControl(
  access: WorkspaceAccess,
  definition: ControlDefinition,
  requestId: string,
  signal: AbortSignal,
): Promise<ControlWriteResult> {
  const body: CreateControl = { ...definition, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const { payload, status } = await request(controlsPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  requireScope(payload, access);
  if (!isControl(payload.control) || (status !== 200 && status !== 201)) throw new Error("Invalid saved control");
  if (payload.control.createdByMemberId !== access.memberId || payload.control.revisedByMemberId !== access.memberId
    || payload.control.revision !== 1) throw new ControlScopeError();
  return { status, control: payload.control };
}

function revisionsPath(controlId: string) {
  return `${controlsPath}/${encodeURIComponent(controlId)}/revisions`;
}

export async function listControlRevisions(
  access: WorkspaceAccess,
  controlId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<ControlHistoryPage> {
  const path = before ? `${revisionsPath(controlId)}?${new URLSearchParams({ before })}` : revisionsPath(controlId);
  const { payload } = await request(path, { signal });
  requireScope(payload, access);
  const { revisions, nextBefore } = payload;
  if (!Array.isArray(revisions) || !revisions.every(isControl) || (nextBefore !== null && !isId(nextBefore))) {
    throw new Error("Invalid control history");
  }
  if (revisions.some((revision) => revision.id !== controlId)) throw new ControlScopeError();
  return { access, revisions, nextBefore };
}

export async function reviseControl(
  access: WorkspaceAccess,
  controlId: string,
  expectedRevision: number,
  definition: ControlDefinition,
  requestId: string,
  signal: AbortSignal,
): Promise<ControlWriteResult> {
  const body: ReviseControl = { ...definition, expectedRevision, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const { payload, status } = await request(revisionsPath(controlId), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  requireScope(payload, access);
  if (!isControl(payload.control) || (status !== 200 && status !== 201)) throw new Error("Invalid saved revision");
  if (payload.control.id !== controlId || payload.control.revisedByMemberId !== access.memberId
    || payload.control.revision !== expectedRevision + 1) throw new ControlScopeError();
  return { status, control: payload.control };
}
