import { formatCount } from "../ui/format";
import { auditText } from "../i18n/audit-review";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { normalizeFrameworkCitation } from "../controls/frameworkReferenceTransport";
import { ControlScopeError, requestControlResponse, type Control } from "../controls/transport";
import type { paths } from "../generated/schema";
import { peopleOf, type OptionalPeople } from "../people/personRecord";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { isRecord, isTimestamp, isTrimmedText, trimProgramText } from "../shared/decoders";
import {
  LINKED_ITEMS_MAX,
  REGISTER_PAGE_SIZE,
  SHORT_REASON_MAX,
  TEXT_MAX,
  TITLE_MAX,
} from "../shared/limits";
import type { FieldProblem } from "../ui/feedback";

type Collection = paths["/api/program/applicability-statements"];
type Detail = paths["/api/program/applicability-statements/{id}"];
type Create = Collection["post"]["requestBody"]["content"]["application/json"];
export type Statement = OptionalPeople<
  Collection["get"]["responses"][200]["content"]["application/json"]["statements"][number],
  "createdBy"
>;
export type StatementEntry = Detail["get"]["responses"][200]["content"]["application/json"]["entries"][number];
/** How the statement's controls stood when it was recorded, counted over every page of them. */
export type StatementStanding = Detail["get"]["responses"][200]["content"]["application/json"]["standing"];
export type StatementInput = Pick<Create, "title" | "entries" | "applicabilityChanges">;
type Implementation = NonNullable<StatementEntry["implementationStatus"]>;
export type DraftEntry = {
  control: Control;
  rationale: string;
  implementationStatus: Implementation | null;
  /**
   * Applicability chosen in the statement form. When it differs from the control's, saving the statement first
   * revises the control (applicability lives on the control), then pins the new revision.
   */
  applicability?: Control["applicability"];
  /** The control's applicability rationale chosen in the form; required when the control is excluded. */
  applicabilityRationale?: string;
}

/** Whether the form changes the control's applicability or its rationale. */
export function changesApplicability(entry: DraftEntry): boolean {
  const applicability = entry.applicability ?? entry.control.applicability;
  const rationale = trimProgramText(entry.applicabilityRationale ?? entry.control.applicabilityRationale ?? "");
  return applicability !== entry.control.applicability
    || (applicability === "excluded" && rationale !== (entry.control.applicabilityRationale ?? ""));
}

/** Only applicability belongs to this edit. The server retains the locked control's other fields. */
export function statementChange(entry: DraftEntry) {
  const { control } = entry;
  const applicability = entry.applicability ?? control.applicability;
  const rationale = trimProgramText(entry.applicabilityRationale ?? control.applicabilityRationale ?? "");
  return {
    controlId: control.id,
    expectedRevision: control.revision,
    applicability,
    applicabilityRationale: applicability === "excluded" ? rationale : null,
  };
}

export const implementationLabels: Record<Implementation, string> = {
  get not_implemented() { return auditText("notImplemented"); }, get in_progress() { return auditText("inProgress"); }, get implemented() { return auditText("implemented"); },
};
export const applicabilityLabels: Record<StatementEntry["applicability"], string> = {
  get applicable() { return auditText("applicable"); }, get excluded() { return auditText("excluded"); },
};
const statementsPath = "/api/program/applicability-statements";

export function isImplementation(value: unknown): value is Implementation {
  return typeof value === "string" && Object.hasOwn(implementationLabels, value);
}

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

export function decodeStatement(value: unknown): Statement {
  const raw = record(value);
  const { id, title, createdAt, createdByMemberId, entryCount } = raw;
  const people = peopleOf(raw, { createdBy: "createdByMemberId" });
  if (!isProgramRecordId(id) || !isTrimmedText(title, TITLE_MAX) || !isValidMemberId(createdByMemberId)
    || !isTimestamp(createdAt)
    || typeof entryCount !== "number" || !Number.isSafeInteger(entryCount) || entryCount < 1) {
    throw new ControlScopeError();
  }
  if (!people) throw new ControlScopeError();
  return { ...people, id, title, createdAt, createdByMemberId, entryCount };
}

/** The standing counts every control of the statement once; anything else is not this statement's. */
function decodeStanding(value: unknown, entryCount: number): StatementStanding {
  const { excluded, implemented, inProgress, notImplemented, notRecorded } = record(value);
  const counts = [excluded, implemented, inProgress, notImplemented, notRecorded];
  if (!counts.every((count) => Number.isSafeInteger(count) && Number(count) >= 0)
    || counts.reduce<number>((sum, count) => sum + Number(count), 0) !== entryCount) throw new ControlScopeError();
  return {
    excluded: Number(excluded), implemented: Number(implemented), inProgress: Number(inProgress),
    notImplemented: Number(notImplemented), notRecorded: Number(notRecorded),
  };
}

function decodeCitations(value: unknown) {
  if (!Array.isArray(value) || value.length > LINKED_ITEMS_MAX) throw new ControlScopeError();
  let previous = 0n;
  return value.map((raw: unknown) => {
    const fields = record(raw);
    const { id, framework, edition, referenceCode } = fields;
    const citation = typeof edition === "string" && typeof referenceCode === "string"
      ? normalizeFrameworkCitation(framework, edition, referenceCode) : undefined;
    if (Object.keys(fields).length !== 4 || !isProgramRecordId(id) || BigInt(id) <= previous
      || !citation || citation.edition !== edition || citation.referenceCode !== referenceCode) throw new ControlScopeError();
    previous = BigInt(id);
    return { id, ...citation };
  });
}

function decodeEntry(value: unknown): StatementEntry & { id: string } {
  const {
    controlId, controlRevision, controlTitle, controlScope, applicability, controlApplicabilityRationale, rationale, implementationStatus,
    frameworkCitations,
  } = record(value);
  if (!isProgramRecordId(controlId) || !isRevisionNumber(controlRevision) || !isTrimmedText(controlTitle, TITLE_MAX) || !isTrimmedText(controlScope, TEXT_MAX)
    || (applicability !== "applicable" && applicability !== "excluded")
    || (controlApplicabilityRationale !== null && !isTrimmedText(controlApplicabilityRationale, TEXT_MAX))
    || (rationale !== null && !isTrimmedText(rationale, SHORT_REASON_MAX)) || (implementationStatus !== null && !isImplementation(implementationStatus))) {
    throw new ControlScopeError();
  }
  return {
    ...(frameworkCitations === undefined ? {} : { frameworkCitations: decodeCitations(frameworkCitations) }),
    id: controlId, controlId, controlRevision, controlTitle, controlScope, applicability, controlApplicabilityRationale, rationale, implementationStatus,
  };
}

function sameStatement(actual: Statement, selected: Statement) {
  return actual.id === selected.id && actual.title === selected.title && actual.createdAt === selected.createdAt
    && actual.createdByMemberId === selected.createdByMemberId && actual.entryCount === selected.entryCount;
}

function sameEntry(actual: StatementEntry, known: StatementEntry) {
  return actual.controlRevision === known.controlRevision && actual.controlTitle === known.controlTitle
    && actual.controlScope === known.controlScope && actual.applicability === known.applicability
    && actual.controlApplicabilityRationale === known.controlApplicabilityRationale
    && JSON.stringify(actual.frameworkCitations) === JSON.stringify(known.frameworkCitations)
    && actual.rationale === known.rationale && actual.implementationStatus === known.implementationStatus;
}

export function verifyStatementExport(text: string, selected: Statement, known: readonly StatementEntry[]) {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new ControlScopeError();
  }
  const payload = record(value);
  const { formatVersion, statement, entries } = payload;
  if (Object.keys(payload).length !== 3 || formatVersion !== 1
    || Object.keys(record(statement)).length !== 5 || !sameStatement(decodeStatement(statement), selected)
    || !Array.isArray(entries) || entries.length !== selected.entryCount) throw new ControlScopeError();

  // Original bytes are downloaded. Reject duplicate keys hidden by JSON.parse.
  let fieldCount = 0;
  for (const token of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) {
    if (token[1] !== undefined) fieldCount += 1;
  }
  let expectedFieldCount = 8;

  const remaining = new Map(known.map((entry) => [entry.controlId, entry]));
  let before: bigint | undefined;
  for (const raw of entries) {
    const entry = decodeEntry(raw);
    const entryFields = entry.frameworkCitations ? 9 : 8;
    if (Object.keys(record(raw)).length !== entryFields) throw new ControlScopeError();
    expectedFieldCount += entryFields + (entry.frameworkCitations?.length ?? 0) * 4;
    const id = BigInt(entry.controlId);
    const observed = remaining.get(entry.controlId);
    if ((before !== undefined && id >= before) || (observed && !sameEntry(entry, observed))) throw new ControlScopeError();
    remaining.delete(entry.controlId);
    before = id;
  }
  if (fieldCount !== expectedFieldCount || remaining.size > 0) throw new ControlScopeError();
}

/** The statement form's fields that a check can name; a rationale is named by its control. */
export type StatementField = "title" | "entries" | `rationale:${string}` | `applicability:${string}`;

export function normalizeStatement(
  rawTitle: string, selected: readonly DraftEntry[],
): { value: StatementInput } | { error: FieldProblem<StatementField> } {
  const title = trimProgramText(rawTitle);
  if (!isTrimmedText(title, TITLE_MAX)) return { error: { field: "title", message: auditText("statementTitleLimit", { limit: TITLE_MAX }) } };
  if (!selected.length) {
    return { error: { field: "entries", message: auditText("selectAtLeastOneControlRevision") } };
  }
  const entries = selected.map(({ control, rationale, implementationStatus }) => ({
    controlId: control.id, controlRevision: control.revision, rationale: trimProgramText(rationale) || null, implementationStatus,
  }));
  const tooLong = entries.find(({ rationale }) => rationale !== null && !isTrimmedText(rationale, SHORT_REASON_MAX));
  if (tooLong) {
    return { error: { field: `rationale:${tooLong.controlId}`, message: auditText("rationaleLimit", { limit: formatCount(SHORT_REASON_MAX) }) } };
  }
  entries.sort((left, right) => Number(BigInt(left.controlId) - BigInt(right.controlId)));
  const applicabilityChanges = selected.filter(changesApplicability).map(statementChange);
  return { value: { title, entries, applicabilityChanges } };
}

export function listStatements(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(statementsPath, "statements", decodeStatement, access, before, signal);
}

export type StatementDetailPage = {
  statement: Statement;
  standing: StatementStanding;
  items: Array<StatementEntry & { id: string }>;
  nextBefore: string | null;
};

/** Reads one statement's header and a page of its pinned controls directly by statement ID. */
export async function readStatementDetailPage(
  access: WorkspaceAccess, statementId: string, before: string | null, acceptedBefore: number, signal: AbortSignal,
  expected?: Statement,
): Promise<StatementDetailPage> {
  if (!isProgramRecordId(statementId)) throw new ControlScopeError();
  const query = before === null ? "" : `?${new URLSearchParams({ before })}`;
  const { payload, status } = await requestControlResponse(`${statementsPath}/${encodeURIComponent(statementId)}${query}`, access, { signal });
  if (status !== 200) throw new ControlScopeError();
  const statement = decodeStatement(record(payload).statement);
  if (statement.id !== statementId) throw new ControlScopeError();
  const reference = expected ?? statement;
  const page = decodeStatementControlPage(payload, reference, before, acceptedBefore);
  return { statement, standing: decodeStanding(record(payload).standing, statement.entryCount), ...page };
}

export function decodeStatementControlPage(payload: unknown, selected: Statement, before: string | null, acceptedBefore: number) {
  const { statement, entries, nextBefore } = record(payload);
  if (!sameStatement(decodeStatement(statement), selected)
    || !Array.isArray(entries) || entries.length > REGISTER_PAGE_SIZE) {
    throw new ControlScopeError();
  }
  const total = acceptedBefore + entries.length;
  if (nextBefore === null ? total !== selected.entryCount : total >= selected.entryCount) throw new ControlScopeError();
  const items = entries.map(decodeEntry);
  let bound = before === null ? null : BigInt(before);
  for (const item of items) {
    const id = BigInt(item.controlId);
    if (bound !== null && id >= bound) throw new ControlScopeError();
    bound = id;
  }
  if (nextBefore !== null && (!isProgramRecordId(nextBefore) || nextBefore !== items.at(-1)?.controlId)) throw new ControlScopeError();
  return { items, nextBefore };
}

export async function createStatement(access: WorkspaceAccess, input: StatementInput, requestId: string, signal: AbortSignal) {
  const body: Create = { ...input, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const { payload, status } = await requestControlResponse(statementsPath, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  const statement = decodeStatement(payload.statement);
  if ((status !== 200 && status !== 201) || statement.createdByMemberId !== access.memberId
    || statement.title !== input.title || statement.entryCount !== input.entries.length) throw new ControlScopeError();
  return statement;
}
