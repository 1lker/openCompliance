import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";

type ControlsEndpoint = paths["/api/controls"];
export type ControlPage = ControlsEndpoint["get"]["responses"][200]["content"]["application/json"];
export type Control = components["schemas"]["Control"];
export type ControlDefinition = components["schemas"]["ControlDefinition"];
type CreateControl = ControlsEndpoint["post"]["requestBody"]["content"]["application/json"];
const controlsPath = "/api/controls";

export class ControlScopeError extends Error {}

export class ControlApiError extends ApiError {
  constructor(status: number, readonly code?: string) {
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

function isControl(value: unknown): value is Control {
  return isRecord(value) && isId(value.id) && typeof value.title === "string"
    && typeof value.objective === "string" && typeof value.scope === "string"
    && isValidMemberId(value.ownerMemberId) && typeof value.ownerActive === "boolean"
    && (value.applicability === "applicable" || value.applicability === "excluded")
    && (value.applicabilityRationale == null || typeof value.applicabilityRationale === "string")
    && isControlDate(value.nextReviewOn) && isValidMemberId(value.createdByMemberId)
    && typeof value.createdAt === "string" && Number.isFinite(Date.parse(value.createdAt));
}

function requireScope(payload: unknown, access: WorkspaceAccess): asserts payload is Record<string, unknown> {
  if (!isRecord(payload) || !isRecord(payload.access) || access.role !== "operator"
    || payload.access.workspaceId !== access.workspaceId || payload.access.memberId !== access.memberId
    || payload.access.role !== "operator") {
    throw new ControlScopeError();
  }
}

async function request(path: string, options: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(response.status, isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined);
  }
  return payload;
}

export async function listControls(access: WorkspaceAccess, before: string | null, signal: AbortSignal): Promise<ControlPage> {
  const path = before ? `${controlsPath}?${new URLSearchParams({ before })}` : controlsPath;
  const payload = await request(path, { signal });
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
): Promise<Control> {
  const body: CreateControl = { ...definition, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const payload = await request(controlsPath, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  requireScope(payload, access);
  if (!isControl(payload.control)) throw new Error("Invalid saved control");
  if (payload.control.createdByMemberId !== access.memberId) throw new ControlScopeError();
  return payload.control;
}
