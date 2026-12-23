import { translate } from "../i18n/workspaceAdmin";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { paths } from "../generated/schema";
import { isPersonOf, peopleOf, type OptionalPeople } from "../people/personRecord";
import {
  isNonNegativeSafeInteger,
  isNullableString,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
  isTrimmedText,
  isValidText,
  trimProgramText,
} from "../shared/decoders";
import { REGISTER_PAGE_SIZE, SCOPE_DESCRIPTION_MAX, SCOPE_NAME_MAX, TEXT_MAX } from "../shared/limits";

type Entries = paths["/api/program/scope"];
type Assignments = paths["/api/controls/{id}/scope-links"];
type Detail = paths["/api/program/scope/{id}"]["get"]["responses"][200]["content"]["application/json"];
type Revisions = paths["/api/program/scope/{id}/revisions"];
type OpenWork = paths["/api/program/scope/{id}/open-work"]["get"]["responses"][200]["content"]["application/json"];
type Create = Entries["post"]["requestBody"]["content"]["application/json"];
type Revise = Revisions["post"]["requestBody"]["content"]["application/json"];
type Retire = paths["/api/program/scope/{id}/retirement"]["post"]["requestBody"]["content"]["application/json"];
type Reenter = paths["/api/program/scope/{id}/periods"]["post"]["requestBody"]["content"]["application/json"];
type CorrectFirstDay = paths["/api/program/scope/{id}/first-day"]["post"]["requestBody"]["content"]["application/json"];
type Attach = Assignments["post"]["requestBody"]["content"]["application/json"];
export type ScopeRegisterEntry = OptionalPeople<
  Entries["get"]["responses"][200]["content"]["application/json"]["entries"][number],
  "createdBy" | "revisedBy"
>;
export type ScopeStatus = ScopeRegisterEntry["status"];
export type ScopeFilter = "active" | "retired";
export type ScopePeriod = OptionalPeople<Detail["periods"][number], "enteredBy" | "retiredBy">;
export type ScopeFirstDayCorrection = OptionalPeople<Detail["firstDayCorrections"][number], "correctedBy">;
export type ScopeRevision = OptionalPeople<
  Revisions["get"]["responses"][200]["content"]["application/json"]["revisions"][number],
  "revisedBy"
>;
export type OpenEvidenceRequest = OpenWork["evidenceRequests"][number];
export type ScopeOpenWork = { requests: OpenEvidenceRequest[]; total: number };
export type ScopeDetail = {
  entry: ScopeRegisterEntry;
  periods: ScopePeriod[];
  firstPeriod?: ScopePeriod;
  firstDayCorrections: ScopeFirstDayCorrection[];
};
export type ScopeEntry = Pick<ScopeRegisterEntry, "id" | "kind" | "name" | "description" | "createdAt" | "createdByMemberId">;
type BaseScopeEntry = ScopeEntry;
export type ScopeAssignment = Omit<Assignments["get"]["responses"][200]["content"]["application/json"]["links"][number], "scopeEntry">
  & { scopeEntry: BaseScopeEntry };
export type ScopeDefinition = Pick<Create, "kind" | "name" | "description">;
export type ScopePage<T> = { items: T[]; nextBefore: string | null };

export type ScopeListOptions = {
  search?: string;
  kinds?: readonly ScopeRegisterEntry["kind"][];
};

const entriesPath = "/api/program/scope";
export const scopeKinds: Record<ScopeRegisterEntry["kind"], string> = {
  get system() { return translate("scope.kind.system"); },
  get entity() { return translate("scope.kind.entity"); },
  get environment() { return translate("scope.kind.environment"); },
};

export function isScopeKind(value: unknown): value is ScopeRegisterEntry["kind"] {
  return typeof value === "string" && Object.hasOwn(scopeKinds, value);
}

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

export function isProgramRecordId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= 9223372036854775807n;
}

export function normalizeScopeDefinition(kind: unknown, name: string, description: string): ScopeDefinition | undefined {
  const title = trimProgramText(name);
  const detail = trimProgramText(description);
  if (isScopeKind(kind) && isValidText(title, SCOPE_NAME_MAX) && isValidText(detail, SCOPE_DESCRIPTION_MAX)) return { kind, name: title, description: detail };
}

export function decodeScopeEntrySummary(value: unknown): Pick<ScopeEntry, "id" | "kind" | "name"> {
  const { id, kind, name } = record(value);
  if (!isProgramRecordId(id) || !isScopeKind(kind) || !isTrimmedText(name, SCOPE_NAME_MAX)) {
    throw new ControlScopeError();
  }
  return { id, kind, name };
}

function decodeEntry(value: unknown): BaseScopeEntry {
  const summary = decodeScopeEntrySummary(value);
  const { description, createdAt, createdByMemberId } = record(value);
  if (!isTrimmedText(description, SCOPE_DESCRIPTION_MAX)
    || !isTimestamp(createdAt) || !isValidMemberId(createdByMemberId)) throw new ControlScopeError();
  return { ...summary, description, createdAt, createdByMemberId };
}

const statuses: ReadonlySet<unknown> = new Set<ScopeStatus>(["pending", "active", "retiring", "retired"]);
const dayPattern = /^\d{4}-\d{2}-\d{2}$/;

export function isScopeDay(value: unknown): value is string {
  return typeof value === "string" && dayPattern.test(value) && Number.isFinite(Date.parse(`${value}T00:00:00Z`));
}

function decodeRegisterEntry(value: unknown): ScopeRegisterEntry {
  const base = decodeEntry(value);
  const {
    revision, revisedAt, revisedByMemberId, status, latestPeriodId, inScopeFrom, retiredOn, linkedControls, linkedRisks,
  } = record(value);
  if (!isPositiveSafeInteger(revision) || !isTimestamp(revisedAt)
    || !isValidMemberId(revisedByMemberId) || !statuses.has(status) || !isProgramRecordId(latestPeriodId)
    || !isScopeDay(inScopeFrom) || (retiredOn !== null && !isScopeDay(retiredOn))
    || !isNonNegativeSafeInteger(linkedControls) || !isNonNegativeSafeInteger(linkedRisks)) throw new ControlScopeError();
  const people = peopleOf(record(value), { createdBy: "createdByMemberId", revisedBy: "revisedByMemberId" });
  if (!people) throw new ControlScopeError();
  return {
    ...people, ...base, revision, revisedAt, revisedByMemberId, status: status as ScopeStatus, latestPeriodId, inScopeFrom,
    retiredOn, linkedControls, linkedRisks,
  };
}

function decodePeriod(value: unknown): ScopePeriod {
  const {
    id, inScopeFrom, enteredAt, enteredByMemberId, entryReason, retiredOn, retiredAt, retiredByMemberId, retirementReason,
  } = record(value);
  if (!isProgramRecordId(id) || !isScopeDay(inScopeFrom) || !isTimestamp(enteredAt) || !isValidMemberId(enteredByMemberId)
    || !isNullableString(entryReason) || (retiredOn !== null && !isScopeDay(retiredOn))
    || (retiredAt !== null && !isTimestamp(retiredAt))
    || (retiredByMemberId !== null && !isValidMemberId(retiredByMemberId)) || !isNullableString(retirementReason)) {
    throw new ControlScopeError();
  }
  const people = peopleOf(record(value), { enteredBy: "enteredByMemberId", retiredBy: "retiredByMemberId" });
  if (!people) throw new ControlScopeError();
  return {
    ...people, id, inScopeFrom, enteredAt, enteredByMemberId, entryReason, retiredOn, retiredAt, retiredByMemberId, retirementReason,
  };
}

function decodeFirstDayCorrection(value: unknown): ScopeFirstDayCorrection {
  const {
    id, periodId, previousInScopeFrom, inScopeFrom, reason, correctedAt, correctedByMemberId,
  } = record(value);
  if (!isProgramRecordId(id) || !isProgramRecordId(periodId)
    || !isScopeDay(previousInScopeFrom) || !isScopeDay(inScopeFrom)
    || !isTrimmedText(reason, TEXT_MAX) || !isTimestamp(correctedAt) || !isValidMemberId(correctedByMemberId)) {
    throw new ControlScopeError();
  }
  const people = peopleOf(record(value), { correctedBy: "correctedByMemberId" });
  if (!people) throw new ControlScopeError();
  return {
    ...people, id, periodId, previousInScopeFrom, inScopeFrom, reason, correctedAt, correctedByMemberId,
  };
}

function decodeRevision(value: unknown): ScopeRevision & { id: string } {
  const { revision, name, description, revisedAt, revisedByMemberId } = record(value);
  if (!isPositiveSafeInteger(revision) || typeof name !== "string"
    || typeof description !== "string" || !isTimestamp(revisedAt) || !isValidMemberId(revisedByMemberId)) {
    throw new ControlScopeError();
  }
  const people = peopleOf(record(value), { revisedBy: "revisedByMemberId" });
  if (!people) throw new ControlScopeError();
  return { ...people, id: String(revision), revision, name, description, revisedAt, revisedByMemberId };
}

function decodeOpenRequest(value: unknown): OpenEvidenceRequest {
  const { id, controlId, controlTitle, assigneeMemberId, prompt, dueOn } = record(value);
  if (!isProgramRecordId(id) || !isProgramRecordId(controlId) || typeof controlTitle !== "string"
    || !isValidMemberId(assigneeMemberId) || typeof prompt !== "string" || !isScopeDay(dueOn)) throw new ControlScopeError();
  return { id, controlId, controlTitle, assigneeMemberId, prompt, dueOn };
}

function decodeAssignment(value: unknown): ScopeAssignment {
  const { id, controlRevision, scopeEntry, linkedAt, linkedByMemberId, linkedBy } = record(value);
  if (!isProgramRecordId(id) || !isRevisionNumber(controlRevision) || !isTimestamp(linkedAt) || !isValidMemberId(linkedByMemberId)
    || !isPersonOf(linkedBy, linkedByMemberId)) {
    throw new ControlScopeError();
  }
  return { id, controlRevision, scopeEntry: decodeEntry(scopeEntry), linkedAt, linkedByMemberId, linkedBy };
}

function controlPath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/scope-links`;
}

/**
 * Decodes one `before`/`nextBefore` descending positive-int64 cursor page, enforcing
 * `REGISTER_PAGE_SIZE`, strictly decreasing IDs below `before`, and `nextBefore === lastItem.id`.
 * Throws `onInvalid()` on any shape or ordering violation.
 */
export function decodeDescendingCursorPage<T extends { id: string }>(
  payload: Record<string, unknown>,
  collection: string,
  before: string | null,
  decode: (value: unknown) => T,
  onInvalid: () => Error,
): ScopePage<T> {
  const raw = payload[collection];
  const nextBefore = payload.nextBefore;
  if (!Array.isArray(raw) || raw.length > REGISTER_PAGE_SIZE) throw onInvalid();
  const items = raw.map(decode);
  let bound = before === null ? null : BigInt(before);
  for (const item of items) {
    const id = BigInt(item.id);
    if (bound !== null && id >= bound) throw onInvalid();
    bound = id;
  }
  if (nextBefore !== null && (typeof nextBefore !== "string" || nextBefore !== items.at(-1)?.id)) {
    throw onInvalid();
  }
  return { items, nextBefore };
}

export async function listProgramRecords<T extends { id: string }>(
  path: string, collection: string, decode: (value: unknown) => T, access: WorkspaceAccess, before: string | null, signal: AbortSignal,
  request = requestControlResponse, separator = "?",
): Promise<ScopePage<T>> {
  const query = before === null ? "" : `${separator}${new URLSearchParams({ before })}`;
  const { payload, status } = await request(path + query, access, { signal });
  if (status !== 200) throw new ControlScopeError();
  return decodeDescendingCursorPage(payload, collection, before, decode, () => new ControlScopeError());
}

function scopeQueryPath(baseParams: Record<string, string>, options?: ScopeListOptions): { path: string; separator: "?" | "&" } {
  const params = new URLSearchParams(baseParams);
  const search = options?.search?.trim();
  if (search) params.set("search", search);
  if (options?.kinds && options.kinds.length > 0) {
    params.set("kind", [...new Set(options.kinds)].sort().join(","));
  }
  const encoded = params.toString();
  return encoded ? { path: `${entriesPath}?${encoded}`, separator: "&" } : { path: entriesPath, separator: "?" };
}

/** Entries in scope today or later, for pickers that assign scope. */
export function listScopeEntries(
  access: WorkspaceAccess, before: string | null, signal: AbortSignal, options?: ScopeListOptions,
) {
  const { path, separator } = scopeQueryPath({}, options);
  return listProgramRecords(path, "entries", decodeEntry, access, before, signal, requestControlResponse, separator);
}

/**
 * Register entries in scope on at least one day from `from` up to the day before `until`, whatever
 * their status today: the entries an audit engagement over that period can name.
 */
export function listScopeInPeriod(
  access: WorkspaceAccess, before: string | null, signal: AbortSignal, period: { from: string; until: string }, options?: ScopeListOptions,
) {
  const { path, separator } = scopeQueryPath({ periodFrom: period.from, periodUntil: period.until }, options);
  return listProgramRecords(path, "entries", decodeRegisterEntry, access, before, signal, requestControlResponse, separator);
}

/**
 * Every entry, active or retired, for naming entries a past record linked. History reads use this
 * so an entry retired after it was linked keeps its name.
 */
export function listEveryScopeEntry(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  const { path, separator } = scopeQueryPath({ status: "all" });
  return listProgramRecords(path, "entries", decodeRegisterEntry, access, before, signal, requestControlResponse, separator);
}

/** The register view of entries, active or retired, with status and in-scope dates. */
export function listScopeRegister(
  access: WorkspaceAccess, before: string | null, signal: AbortSignal, filter: ScopeFilter, options?: ScopeListOptions,
) {
  const { path, separator } = scopeQueryPath(filter === "active" ? {} : { status: filter }, options);
  return listProgramRecords(path, "entries", decodeRegisterEntry, access, before, signal, requestControlResponse, separator);
}

function entryPath(id: string, suffix = "") {
  return `${entriesPath}/${encodeURIComponent(id)}${suffix}`;
}

export async function readScopeEntry(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<ScopeDetail> {
  const { payload, status } = await requestControlResponse(entryPath(id), access, { signal });
  const { periods, firstPeriod, firstDayCorrections } = payload;
  if (status !== 200 || !Array.isArray(periods) || periods.length > REGISTER_PAGE_SIZE) throw new ControlScopeError();
  if (firstDayCorrections !== undefined && (!Array.isArray(firstDayCorrections) || firstDayCorrections.length > REGISTER_PAGE_SIZE)) {
    throw new ControlScopeError();
  }
  const entry = decodeRegisterEntry(payload.entry);
  if (entry.id !== id) throw new ControlScopeError();
  const decodedPeriods = periods.map(decodePeriod);
  const decodedFirstPeriod = firstPeriod !== undefined ? decodePeriod(firstPeriod) : decodedPeriods.at(-1);
  const decodedCorrections = firstDayCorrections !== undefined
    ? firstDayCorrections.map(decodeFirstDayCorrection)
    : [];
  return { entry, periods: decodedPeriods, firstPeriod: decodedFirstPeriod, firstDayCorrections: decodedCorrections };
}

export function listScopeRevisions(access: WorkspaceAccess, id: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(entryPath(id, "/revisions"), "revisions", decodeRevision, access, before, signal);
}

export async function readScopeOpenWork(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<ScopeOpenWork> {
  const { payload, status } = await requestControlResponse(entryPath(id, "/open-work"), access, { signal });
  const { evidenceRequests, openEvidenceRequests } = payload;
  if (status !== 200 || !Array.isArray(evidenceRequests) || evidenceRequests.length > REGISTER_PAGE_SIZE || !isNonNegativeSafeInteger(openEvidenceRequests)
    || openEvidenceRequests < evidenceRequests.length) throw new ControlScopeError();
  return { requests: evidenceRequests.map(decodeOpenRequest), total: openEvidenceRequests };
}

export function listScopeAssignments(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(controlPath(controlId), "links", decodeAssignment, access, before, signal);
}

async function post(path: string, access: WorkspaceAccess, body: Create | Attach | Revise | Retire | Reenter | CorrectFirstDay, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return { payload, status };
}

/** Records a new entry, in scope from `inScopeFrom` when given, otherwise from the day it is recorded. */
export async function createScopeEntry(
  access: WorkspaceAccess, input: ScopeDefinition, requestId: string, signal: AbortSignal, inScopeFrom?: string,
) {
  const { payload } = await post(entriesPath, access, {
    ...input, ...(inScopeFrom ? { inScopeFrom } : {}), requestId, workspaceId: access.workspaceId, memberId: access.memberId,
  }, signal);
  const entry = decodeRegisterEntry(payload.entry);
  if (entry.createdByMemberId !== access.memberId || entry.kind !== input.kind
    || entry.name !== input.name || entry.description !== input.description
    || (inScopeFrom !== undefined && entry.inScopeFrom !== inScopeFrom)) throw new ControlScopeError();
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

export async function removeScopeLink(
  access: WorkspaceAccess, controlId: string, linkId: string, signal: AbortSignal,
): Promise<void> {
  const { status } = await requestControlResponse(
    `${controlPath(controlId)}/${encodeURIComponent(linkId)}`,
    access,
    { method: "DELETE", signal },
  );
  if (status !== 200) throw new ControlScopeError();
}

export async function reviseScopeEntry(
  access: WorkspaceAccess, entry: ScopeRegisterEntry, input: Pick<ScopeDefinition, "name" | "description">, requestId: string, signal: AbortSignal,
) {
  // The form's input also carries the entry's kind, which a revision cannot change and the server refuses.
  const { name, description } = input;
  const { payload } = await post(entryPath(entry.id, "/revisions"), access, {
    name, description, requestId, expectedRevision: entry.revision, workspaceId: access.workspaceId, memberId: access.memberId,
  }, signal);
  const saved = decodeRegisterEntry(payload.entry);
  if (saved.id !== entry.id || saved.name !== input.name || saved.description !== input.description) throw new ControlScopeError();
  return saved;
}

export async function retireScopeEntry(
  access: WorkspaceAccess, entry: ScopeRegisterEntry, input: { retiredOn: string; reason: string }, requestId: string, signal: AbortSignal,
) {
  const { payload } = await post(entryPath(entry.id, "/retirement"), access, {
    ...input, requestId, periodId: entry.latestPeriodId, workspaceId: access.workspaceId, memberId: access.memberId,
  }, signal);
  const saved = decodeRegisterEntry(payload.entry);
  if (saved.id !== entry.id || saved.retiredOn !== input.retiredOn) throw new ControlScopeError();
  return saved;
}

export async function correctScopeFirstDay(
  access: WorkspaceAccess,
  entry: ScopeRegisterEntry,
  firstPeriod: ScopePeriod,
  input: { inScopeFrom: string; reason: string },
  requestId: string,
  signal: AbortSignal,
) {
  const { payload } = await post(entryPath(entry.id, "/first-day"), access, {
    ...input,
    requestId,
    periodId: firstPeriod.id,
    expectedInScopeFrom: firstPeriod.inScopeFrom,
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  }, signal);
  const saved = decodeRegisterEntry(payload.entry);
  if (saved.id !== entry.id
    || (saved.latestPeriodId === firstPeriod.id && saved.inScopeFrom !== input.inScopeFrom)) {
    throw new ControlScopeError();
  }
  return saved;
}

export async function reenterScopeEntry(
  access: WorkspaceAccess, entry: ScopeRegisterEntry, input: Pick<Reenter, "inScopeFrom" | "reason">,
  requestId: string, signal: AbortSignal,
) {
  const { payload } = await post(entryPath(entry.id, "/periods"), access, {
    ...input, requestId, expectedPeriodId: entry.latestPeriodId, workspaceId: access.workspaceId, memberId: access.memberId,
  }, signal);
  const saved = decodeRegisterEntry(payload.entry);
  if (saved.id !== entry.id || saved.latestPeriodId === entry.latestPeriodId
    || saved.inScopeFrom !== input.inScopeFrom) throw new ControlScopeError();
  return saved;
}
