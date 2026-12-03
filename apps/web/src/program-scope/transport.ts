import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { paths } from "../generated/schema";

type Entries = paths["/api/program/scope"];
type Assignments = paths["/api/controls/{id}/scope-links"];
type Create = Entries["post"]["requestBody"]["content"]["application/json"];
type Attach = Assignments["post"]["requestBody"]["content"]["application/json"];
export type ScopeEntry = Entries["get"]["responses"][200]["content"]["application/json"]["entries"][number];
export type ScopeAssignment = Assignments["get"]["responses"][200]["content"]["application/json"]["links"][number];
export type ScopeDefinition = Pick<Create, "kind" | "name" | "description">;
export type ScopePage<T> = { items: T[]; nextBefore: string | null };

const entriesPath = "/api/program/scope";
export const scopeKinds: Record<ScopeEntry["kind"], string> = {
  system: "System", entity: "Organizational entity", environment: "Environment",
};

function isKind(value: unknown): value is ScopeEntry["kind"] {
  return typeof value === "string" && Object.hasOwn(scopeKinds, value);
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

export function isProgramRecordId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function validText(value: string, max: number) {
  return value.length > 0 && !value.includes("\0") && [...value].length <= max;
}

export function trimProgramText(value: string) {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

export function normalizeScopeDefinition(kind: unknown, name: string, description: string): ScopeDefinition | undefined {
  const title = trimProgramText(name);
  const detail = trimProgramText(description);
  if (isKind(kind) && validText(title, 120) && validText(detail, 1000)) return { kind, name: title, description: detail };
}

export function decodeScopeEntrySummary(value: unknown): Pick<ScopeEntry, "id" | "kind" | "name"> {
  const { id, kind, name } = record(value);
  if (!isProgramRecordId(id) || !isKind(kind) || typeof name !== "string" || name !== trimProgramText(name) || !validText(name, 120)) {
    throw new ControlScopeError();
  }
  return { id, kind, name };
}

function decodeEntry(value: unknown): ScopeEntry {
  const summary = decodeScopeEntrySummary(value);
  const { description, createdAt, createdByMemberId } = record(value);
  if (typeof description !== "string" || description !== trimProgramText(description) || !validText(description, 1000)
    || !isTimestamp(createdAt) || !isValidMemberId(createdByMemberId)) throw new ControlScopeError();
  return { ...summary, description, createdAt, createdByMemberId };
}

function decodeAssignment(value: unknown): ScopeAssignment {
  const { id, controlRevision, scopeEntry, linkedAt, linkedByMemberId } = record(value);
  if (!isProgramRecordId(id) || typeof controlRevision !== "number" || !Number.isInteger(controlRevision)
    || controlRevision < 1 || controlRevision > 2147483647 || !isTimestamp(linkedAt) || !isValidMemberId(linkedByMemberId)) {
    throw new ControlScopeError();
  }
  return { id, controlRevision, scopeEntry: decodeEntry(scopeEntry), linkedAt, linkedByMemberId };
}

function controlPath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/scope-links`;
}

export async function listProgramRecords<T extends { id: string }>(
  path: string, collection: string, decode: (value: unknown) => T, access: WorkspaceAccess, before: string | null, signal: AbortSignal,
  request = requestControlResponse,
): Promise<ScopePage<T>> {
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await request(path + query, access, { signal });
  const raw = payload[collection];
  const nextBefore = payload.nextBefore;
  if (status !== 200 || !Array.isArray(raw) || raw.length > 30) throw new ControlScopeError();
  const items = raw.map(decode);
  let bound = before === null ? null : BigInt(before);
  for (const item of items) {
    const id = BigInt(item.id);
    if (bound !== null && id >= bound) throw new ControlScopeError();
    bound = id;
  }
  if (nextBefore !== null && (!isProgramRecordId(nextBefore) || nextBefore !== items.at(-1)?.id)) throw new ControlScopeError();
  return { items, nextBefore };
}

export function listScopeEntries(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(entriesPath, "entries", decodeEntry, access, before, signal);
}

export function listScopeAssignments(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(controlPath(controlId), "links", decodeAssignment, access, before, signal);
}

async function post(path: string, access: WorkspaceAccess, body: Create | Attach, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return { payload, status };
}

export async function createScopeEntry(access: WorkspaceAccess, input: ScopeDefinition, requestId: string, signal: AbortSignal) {
  const { payload } = await post(entriesPath, access, {
    ...input, requestId, workspaceId: access.workspaceId, memberId: access.memberId,
  }, signal);
  const entry = decodeEntry(payload.entry);
  if (entry.createdByMemberId !== access.memberId || entry.kind !== input.kind
    || entry.name !== input.name || entry.description !== input.description) throw new ControlScopeError();
  return entry;
}

export async function assignScopeEntry(
  access: WorkspaceAccess, controlId: string, revision: number, selected: ScopeEntry, signal: AbortSignal,
) {
  const { payload, status } = await post(controlPath(controlId), access, {
    workspaceId: access.workspaceId, memberId: access.memberId, expectedRevision: revision, scopeEntryId: selected.id,
  }, signal);
  const link = decodeAssignment(payload.link);
  const { scopeEntry } = link;
  if (link.controlRevision !== revision || (status === 201 && link.linkedByMemberId !== access.memberId)
    || scopeEntry.id !== selected.id || scopeEntry.kind !== selected.kind
    || scopeEntry.name !== selected.name || scopeEntry.description !== selected.description
    || scopeEntry.createdAt !== selected.createdAt || scopeEntry.createdByMemberId !== selected.createdByMemberId) {
    throw new ControlScopeError();
  }
  return { link, status };
}
