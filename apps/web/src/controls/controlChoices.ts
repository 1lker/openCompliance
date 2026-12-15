import type { WorkspaceAccess } from "../api";
import { isProgramRecordId } from "../program-scope/transport";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { ControlScopeError, listControlRevisions, listControls, type Control } from "./transport";

export function isRevisionNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 2147483647;
}

function validatePage<T extends { id: string }>(items: T[], before: string | null, nextBefore: string | null) {
  if (items.length > REGISTER_PAGE_SIZE || (nextBefore !== null && nextBefore !== items.at(-1)?.id)) throw new ControlScopeError();
  let bound = before === null ? null : BigInt(before);
  for (const item of items) {
    if (!isProgramRecordId(item.id)) throw new ControlScopeError();
    const key = BigInt(item.id);
    if (bound !== null && key >= bound) throw new ControlScopeError();
    bound = key;
  }
  return { items, nextBefore };
}

export async function listControlChoices(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  const { controls, nextBefore } = await listControls(access, before, signal);
  if (controls.some(({ revision }) => !isRevisionNumber(revision))) throw new ControlScopeError();
  return validatePage(controls, before, nextBefore);
}

/**
 * Loads every control in the workspace by walking cursor pages monotonically via `listControlChoices`
 * (whose `validatePage` enforces strictly decreasing numeric IDs and throws `ControlScopeError` on cycles).
 */
export async function drainWorkspaceControls(access: WorkspaceAccess, signal: AbortSignal): Promise<Control[]> {
  const all: Control[] = [];
  let cursor: string | null = null;
  for (;;) {
    const { items, nextBefore } = await listControlChoices(access, cursor, withRequestTimeout(signal));
    all.push(...items);
    if (nextBefore === null || items.length === 0) break;
    cursor = nextBefore;
  }
  return all;
}

export async function listOlderControlChoices(access: WorkspaceAccess, control: Control, before: string | null, signal: AbortSignal) {
  const boundary = before ?? String(control.revision);
  const { revisions, nextBefore } = await listControlRevisions(access, control.id, boundary, signal);
  if (revisions.some((snapshot) => !isRevisionNumber(snapshot.revision)
    || snapshot.createdAt !== control.createdAt || snapshot.createdByMemberId !== control.createdByMemberId)) {
    throw new ControlScopeError();
  }
  return validatePage(revisions.map((snapshot) => ({ id: String(snapshot.revision), snapshot })), boundary, nextBefore);
}

/** Loads every older revision of `control` by draining cursor pages monotonically. */
export async function drainOlderControlChoices(access: WorkspaceAccess, control: Control, signal: AbortSignal): Promise<Control[]> {
  const older: Control[] = [];
  let cursor: string | null = null;
  for (;;) {
    const { items, nextBefore } = await listOlderControlChoices(access, control, cursor, withRequestTimeout(signal));
    for (const item of items) older.push(item.snapshot);
    if (nextBefore === null || items.length === 0) break;
    cursor = nextBefore;
  }
  return older;
}
