import type { MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";

export type ScopedDrillDownSnapshot = {
  workspaceId: string;
  memberId: string;
  role: WorkspaceAccess["role"];
  scopeEntryId: string;
  scopePageDepth: number;
  controlPageDepth: number;
  controlId: string;
};

const historyStateKey = "ocScopedEvidenceReturn";
const maxRestoreDepth = 50;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPositiveDepth(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1 && value <= maxRestoreDepth;
}

function clampDepth(value: number): number {
  if (!Number.isFinite(value) || value < 1) return 1;
  return Math.min(Math.trunc(value), maxRestoreDepth);
}

function decodeSnapshot(value: unknown): ScopedDrillDownSnapshot | undefined {
  if (!isRecord(value)) return undefined;
  const { workspaceId, memberId, role, scopeEntryId, scopePageDepth, controlPageDepth, controlId } = value;
  if (
    typeof workspaceId !== "string"
    || !workspaceId
    || typeof memberId !== "string"
    || !memberId
    || role !== "operator"
    || !isProgramRecordId(scopeEntryId)
    || !isProgramRecordId(controlId)
    || !isPositiveDepth(scopePageDepth)
    || !isPositiveDepth(controlPageDepth)
  ) {
    return undefined;
  }
  return {
    workspaceId,
    memberId,
    role,
    scopeEntryId,
    scopePageDepth,
    controlPageDepth,
    controlId,
  };
}

function isPlainActivation(event: MouseEvent): boolean {
  return (
    !event.defaultPrevented
    && event.button === 0
    && !event.metaKey
    && !event.ctrlKey
    && !event.shiftKey
    && !event.altKey
  );
}

/** Removes any stored scoped-evidence drill-down snapshot from the current history entry. */
export function clearScopedDrillDownState(): void {
  const current = window.history.state;
  if (!isRecord(current) || !Object.hasOwn(current, historyStateKey)) return;
  const next: Record<string, unknown> = { ...current };
  delete next[historyStateKey];
  const targetUrl = `${window.location.pathname}${window.location.search}`;
  window.history.replaceState(Object.keys(next).length > 0 ? next : null, "", targetUrl);
}

/** Records actor-bound drill-down return state on the current Overview history entry before navigation. */
export function recordScopedDrillDown(
  event: MouseEvent,
  access: WorkspaceAccess,
  snapshot: Omit<ScopedDrillDownSnapshot, "workspaceId" | "memberId" | "role">,
): void {
  if (!isPlainActivation(event)) return;
  if (
    access.role !== "operator"
    || access.workspaceId === "demo"
    || !isProgramRecordId(snapshot.scopeEntryId)
    || !isProgramRecordId(snapshot.controlId)
  ) {
    return;
  }
  const entry: ScopedDrillDownSnapshot = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    role: access.role,
    scopeEntryId: snapshot.scopeEntryId,
    scopePageDepth: clampDepth(snapshot.scopePageDepth),
    controlPageDepth: clampDepth(snapshot.controlPageDepth),
    controlId: snapshot.controlId,
  };
  const current = isRecord(window.history.state) ? window.history.state : {};
  const targetUrl = `${window.location.pathname}${window.location.search}`;
  window.history.replaceState({ ...current, [historyStateKey]: entry }, "", targetUrl);
}

/** Reads and validates the drill-down snapshot for the active operator without mutating history state yet. */
export function peekScopedDrillDown(access: WorkspaceAccess): ScopedDrillDownSnapshot | undefined {
  const current = window.history.state;
  if (!isRecord(current) || !Object.hasOwn(current, historyStateKey)) return undefined;
  const decoded = decodeSnapshot(current[historyStateKey]);
  if (
    !decoded
    || access.role !== "operator"
    || access.workspaceId === "demo"
    || decoded.workspaceId !== access.workspaceId
    || decoded.memberId !== access.memberId
    || decoded.role !== access.role
  ) {
    clearScopedDrillDownState();
    return undefined;
  }
  return decoded;
}
