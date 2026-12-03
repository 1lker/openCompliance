import type { MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { resolveInternalNavigationTarget } from "../workspace-session/selectors";
import { isCheckId, type ExceptionRow, type ExceptionScope } from "./transport";

type ReturnState = Pick<ExceptionRow, "exceptionId" | "checkId"> & { scope: ExceptionScope; depth: number };
const entryKey = "ocExceptionReadinessReturn";
const maxDepth = 50;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function readExceptionReturn(access: WorkspaceAccess): ReturnState | undefined {
  const current: unknown = window.history.state;
  if (!isRecord(current)) return;
  const entry = current[entryKey];
  if (!isRecord(entry)) return;
  const { workspaceId, memberId, role, scope, depth, exceptionId, checkId } = entry;
  if (role !== "operator" || access.role !== role || access.workspaceId === "demo" || workspaceId !== access.workspaceId
    || memberId !== access.memberId || (scope !== "open" && scope !== "closed") || !isProgramRecordId(exceptionId)
    || !isCheckId(checkId) || typeof depth !== "number" || !Number.isSafeInteger(depth) || depth < 1 || depth > maxDepth) return;
  return { scope, depth, exceptionId, checkId };
}

export function clearExceptionReturn() {
  const current: unknown = window.history.state;
  if (!isRecord(current) || !Object.hasOwn(current, entryKey)) return;
  const next = { ...current };
  delete next[entryKey];
  window.history.replaceState(Object.keys(next).length ? next : null, "");
}

export function recordExceptionReturn(event: MouseEvent, access: WorkspaceAccess, selection: ReturnState) {
  if (access.role !== "operator" || access.workspaceId === "demo" || !resolveInternalNavigationTarget(event, window.location.origin)) return;
  const current: unknown = window.history.state;
  const { workspaceId, memberId, role } = access;
  const { exceptionId, checkId, scope, depth } = selection;
  const entry = { workspaceId, memberId, role, exceptionId, checkId, scope, depth: Math.min(depth, maxDepth) };
  window.history.replaceState({ ...(isRecord(current) ? current : {}), [entryKey]: entry }, "");
}
