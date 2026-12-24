import { translate, inlineCount } from "../i18n/auditEngagements";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { isMember } from "./helpers";
import { fetchJson } from "./http";

export type AuditRequest = components["schemas"]["AuditRequest"];
export type AuditRequestState = components["schemas"]["AuditRequestState"];
export type AuditRequestDueState = components["schemas"]["AuditRequestDueState"];
export type AuditRequestAnswer = components["schemas"]["AuditRequestAnswer"];
export type AuditRequestMessage = components["schemas"]["AuditRequestMessage"];
export type AuditRequestThread = components["schemas"]["AuditRequestThread"];
export type AuditRequestDetail = components["schemas"]["AuditRequestDetail"];
export type EngagementAuditRequests = components["schemas"]["EngagementAuditRequests"];

const WAITING_ON_ORGANIZATION = new Set<AuditRequestState>(["open", "in_review", "returned"]);

/** The audit team still waits for the organization's answer. */
export function isWaitingOnOrganization({ state }: Pick<AuditRequest, "state">): boolean {
  return WAITING_ON_ORGANIZATION.has(state);
}

const STATES: ReadonlySet<unknown> = new Set<AuditRequestState>([
  "open", "in_review", "submitted", "returned", "accepted", "withdrawn",
]);
const DUE_STATES: ReadonlySet<unknown> = new Set<AuditRequestDueState>(["none", "due_soon", "due_today", "overdue"]);
const ROLES: ReadonlySet<unknown> = new Set(["operator", "reviewer", "tester", "participant"]);
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function isPerson(value: unknown): boolean {
  return isRecord(value) && isNonEmptyString(value.id) && isPersonOf(value, value.id);
}

function isNullablePerson(value: unknown): boolean {
  return value === null || isPerson(value);
}

function isNullableDate(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && ISO_DATE.test(value));
}

function isRequest(value: unknown): value is AuditRequest {
  return isRecord(value) && isNonEmptyString(value.id) && isPositiveSafeInteger(value.number)
    && isNonEmptyString(value.title) && typeof value.detail === "string"
    && isNullableString(value.controlId) && isNullableString(value.controlTitle)
    && isNullableString(value.populationId)
    && (value.sampleOrdinal === null || isPositiveSafeInteger(value.sampleOrdinal))
    && isNullableString(value.sampleLabel)
    && isNullableDate(value.auditorDueOn) && DUE_STATES.has(value.dueState)
    && isNullablePerson(value.owner) && isNullableDate(value.internalDueOn) && DUE_STATES.has(value.internalDueState)
    && STATES.has(value.state) && isNullableString(value.importKey)
    && isPerson(value.requestedBy) && ROLES.has(value.requestedByRole)
    && isTimestamp(value.requestedAt) && isTimestamp(value.stateChangedAt)
    && isNonNegativeSafeInteger(value.messageCount) && isNonNegativeSafeInteger(value.sentAnswers);
}

function isAttachment(value: unknown): boolean {
  return value === null || (isRecord(value) && isNonEmptyString(value.documentId) && isPositiveSafeInteger(value.version)
    && typeof value.title === "string" && typeof value.fileName === "string" && typeof value.contentType === "string"
    && isNonNegativeSafeInteger(value.sizeBytes));
}

function isAnswer(value: unknown): value is AuditRequestAnswer {
  return isRecord(value) && isNonEmptyString(value.id) && typeof value.note === "string"
    && isNullableString(value.sourceReference) && isAttachment(value.attachment)
    && isPerson(value.preparedBy) && isTimestamp(value.preparedAt) && isNullableTimestamp(value.discardedAt)
    && isNullablePerson(value.sentBy) && isNullableTimestamp(value.sentAt) && typeof value.singleOperator === "boolean"
    && (value.decision === null || value.decision === "accepted" || value.decision === "returned")
    && isNullableString(value.decisionReason) && isNullablePerson(value.decidedBy) && isNullableTimestamp(value.decidedAt);
}

function isMessage(value: unknown): value is AuditRequestMessage {
  return isRecord(value) && isNonEmptyString(value.id) && (value.thread === "internal" || value.thread === "shared")
    && typeof value.body === "string" && isPerson(value.author) && ROLES.has(value.authorRole)
    && isTimestamp(value.postedAt);
}

function path(engagementId: string, ...parts: string[]) {
  return [`/api/audit-engagements/${encodeURIComponent(engagementId)}/requests`, ...parts.map(encodeURIComponent)].join("/");
}

function post(access: WorkspaceAccess, url: string, body: object, signal: AbortSignal) {
  return fetchJson(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
}

function detailOf(payload: unknown): AuditRequestDetail {
  if (!isRecord(payload) || !isMember(payload.access) || !isRequest(payload.request)
    || !Array.isArray(payload.answers) || !payload.answers.every(isAnswer)
    || !Array.isArray(payload.messages) || !payload.messages.every(isMessage)) {
    throw new Error("Invalid audit request");
  }
  return payload as AuditRequestDetail;
}

/** Accepted and withdrawn requests are settled: no owner to chase and nothing more to post. */
export function isActive(request: AuditRequest) {
  return request.state !== "accepted" && request.state !== "withdrawn";
}

/** Every request of the engagement, as this member may read it, in number order. */
export async function listRequests(engagementId: string, signal: AbortSignal): Promise<EngagementAuditRequests> {
  const payload = await fetchJson(path(engagementId), { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)
    || !Array.isArray(payload.requests) || !payload.requests.every(isRequest)) {
    throw new Error("Invalid audit requests");
  }
  return payload as EngagementAuditRequests;
}

/** One request with its answers and the messages this member may read. */
export async function readRequest(engagementId: string, requestId: string, signal: AbortSignal) {
  const detail = detailOf(await fetchJson(path(engagementId, requestId), { method: "GET", signal }));
  if (detail.request.id !== requestId) throw new Error("Invalid audit request");
  return detail;
}

export type NewRequestInput = {
  title: string;
  detail?: string;
  controlId?: string;
  populationId?: string;
  sampleOrdinal?: number;
  auditorDueOn?: string;
};

export async function createRequest(access: WorkspaceAccess, engagementId: string, input: NewRequestInput, signal: AbortSignal) {
  return detailOf(await post(access, path(engagementId), input, signal));
}

export type ImportRowInput = { key: string; title: string; detail?: string; auditorDueOn?: string };

export async function importRequests(
  access: WorkspaceAccess,
  engagementId: string,
  rows: readonly ImportRowInput[],
  signal: AbortSignal,
): Promise<{ created: number; skipped: number }> {
  const payload = await post(access, path(engagementId, "import"), { rows }, signal);
  if (!isRecord(payload) || !isMember(payload.access)
    || !isNonNegativeSafeInteger(payload.created) || !isNonNegativeSafeInteger(payload.skipped)) {
    throw new Error("Invalid import result");
  }
  return { created: payload.created, skipped: payload.skipped };
}

/** Assigns the request as it was `read`; answers `revision_changed` when its owner or internal due date changed since. */
export async function assignRequest(
  access: WorkspaceAccess,
  engagementId: string,
  read: Pick<AuditRequest, "id" | "owner" | "internalDueOn">,
  input: { ownerMemberId: string | null; internalDueOn: string | null },
  signal: AbortSignal,
) {
  const expected = { ownerMemberId: read.owner?.id ?? null, internalDueOn: read.internalDueOn ?? null };
  return detailOf(await post(access, path(engagementId, read.id, "assign"), { ...input, expected }, signal));
}

export async function postRequestMessage(
  access: WorkspaceAccess,
  engagementId: string,
  requestId: string,
  input: { thread: AuditRequestThread; body: string },
  signal: AbortSignal,
) {
  return detailOf(await post(access, path(engagementId, requestId, "messages"), input, signal));
}

export async function prepareAnswer(
  access: WorkspaceAccess,
  engagementId: string,
  requestId: string,
  input: { note: string; sourceReference?: string; attachment?: { documentId: string; version: number } },
  signal: AbortSignal,
) {
  return detailOf(await post(access, path(engagementId, requestId, "answers"), input, signal));
}

export async function sendAnswer(
  access: WorkspaceAccess,
  engagementId: string,
  requestId: string,
  answerId: string,
  singleOperator: boolean,
  signal: AbortSignal,
) {
  return detailOf(await post(access, path(engagementId, requestId, "answers", answerId, "send"), { singleOperator }, signal));
}

export async function discardAnswer(
  access: WorkspaceAccess,
  engagementId: string,
  requestId: string,
  answerId: string,
  signal: AbortSignal,
) {
  return detailOf(await post(access, path(engagementId, requestId, "answers", answerId, "discard"), {}, signal));
}

export async function decideAnswer(
  access: WorkspaceAccess,
  engagementId: string,
  requestId: string,
  answerId: string,
  input: { decision: "accepted" | "returned"; reason?: string },
  signal: AbortSignal,
) {
  return detailOf(await post(access, path(engagementId, requestId, "answers", answerId, "decision"), input, signal));
}

export async function withdrawRequest(access: WorkspaceAccess, engagementId: string, requestId: string, signal: AbortSignal) {
  return detailOf(await post(access, path(engagementId, requestId, "withdraw"), {}, signal));
}

/** Where the browser downloads an answer's attached document. */
export function answerAttachmentHref(engagementId: string, requestId: string, answerId: string): string {
  return path(engagementId, requestId, "answers", answerId, "attachment");
}

/** Splits CSV text into rows of fields, honouring quotes and doubled quotes. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (quoted) {
      if (character === "\"") {
        if (text[index + 1] === "\"") {
          field += "\"";
          index += 1;
        } else {
          quoted = false;
        }
      } else {
        field += character;
      }
    } else if (character === "\"") {
      quoted = true;
    } else if (character === ",") {
      row.push(field);
      field = "";
    } else if (character === "\n" || character === "\r") {
      if (character === "\r" && text[index + 1] === "\n") index += 1;
      row.push(field);
      if (row.some((value) => value.trim() !== "")) rows.push(row);
      row = [];
      field = "";
    } else {
      field += character;
    }
  }
  row.push(field);
  if (row.some((value) => value.trim() !== "")) rows.push(row);
  return rows;
}

export type ImportPreview = { rows: ImportRowInput[]; problems: string[] };

const HEADERS = { key: ["key", "id", "ref", "reference", "#"], title: ["title", "request", "item", "name"], detail: ["detail", "details", "description", "notes"], due: ["due", "due date", "due on", "auditor due", "duedate"] };

/**
 * Reads a request list exported from a spreadsheet: a header row naming at least a key and a title column, then one
 * request per row. Dates are YYYY-MM-DD. Every problem names its row so the operator can fix the file.
 */
export function previewImport(text: string): ImportPreview {
  const table = parseCsv(text);
  const [first] = table;
  if (!first) return { rows: [], problems: [translate("theFileIsEmpty")] };
  const header = first.map((value) => value.trim().toLowerCase());
  const column = (names: readonly string[]) => header.findIndex((value) => names.includes(value));
  const key = column(HEADERS.key);
  const title = column(HEADERS.title);
  const detail = column(HEADERS.detail);
  const due = column(HEADERS.due);
  if (key < 0 || title < 0) {
    return { rows: [], problems: [translate("theFirstRowMustNameAKeyColumnAnd")] };
  }
  const rows: ImportRowInput[] = [];
  const problems: string[] = [];
  const seen = new Set<string>();
  table.slice(1).forEach((cells, index) => {
    const line = index + 2;
    const rowKey = (cells[key] ?? "").trim();
    const rowTitle = (cells[title] ?? "").trim();
    const rowDetail = detail >= 0 ? (cells[detail] ?? "").trim() : "";
    const rowDue = due >= 0 ? (cells[due] ?? "").trim() : "";
    if (!rowKey || !rowTitle) {
      problems.push(translate("rowLineAKeyAndATitleAreNeeded", { line: inlineCount(line) }));
      return;
    }
    if (rowKey.length > 100) problems.push(translate("rowLineTheKeyIsLongerThan100Characters", { line: inlineCount(line) }));
    if (rowTitle.length > 200) problems.push(translate("rowLineTheTitleIsLongerThan200Characters", { line: inlineCount(line) }));
    if (rowDue && !ISO_DATE.test(rowDue)) problems.push(translate("rowLineWriteTheDueDateAsYYYYMM", { line: inlineCount(line) }));
    if (seen.has(rowKey)) problems.push(translate("rowLineTheKeyRowKeyAppearsTwice", { line: inlineCount(line), rowKey }));
    seen.add(rowKey);
    rows.push({
      key: rowKey,
      title: rowTitle,
      ...(rowDetail ? { detail: rowDetail } : {}),
      ...(rowDue ? { auditorDueOn: rowDue } : {}),
    });
  });
  if (rows.length > 200) problems.push(translate("oneImportTakesUpTo200RequestsSplitThe"));
  return { rows, problems };
}

export type AuditRequestReadiness = components["schemas"]["AuditRequestReadiness"];
export type AuditRequestListSummary = components["schemas"]["AuditRequestListSummary"];
export type AuditRequestListReadiness = components["schemas"]["AuditRequestListReadiness"];
export type ReadyRequest = components["schemas"]["ReadyRequest"];

const READINESS: ReadonlySet<unknown> = new Set<AuditRequestReadiness>([
  "ready", "due_soon", "stale", "missing", "not_applicable", "not_set_up",
]);
const KINDS: ReadonlySet<unknown> = new Set(["point_in_time", "population", "sample"]);
const ITEM_STATES: ReadonlySet<unknown> = new Set(["missing", "current", "due_soon", "stale", "not_applicable"]);
const COUNT_KEYS = ["ready", "dueSoon", "stale", "missing", "notApplicable", "notSetUp"] as const;

function isListSummary(value: unknown): value is AuditRequestListSummary {
  return isRecord(value) && isNonEmptyString(value.id) && isNonEmptyString(value.version)
    && isNonEmptyString(value.name) && typeof value.note === "string"
    && Array.isArray(value.frameworks) && value.frameworks.every(isNonEmptyString)
    && typeof value.frameworkActive === "boolean" && isNonNegativeSafeInteger(value.requestCount)
    && isRecord(value.counts) && COUNT_KEYS.every((key) => isNonNegativeSafeInteger((value.counts as Record<string, unknown>)[key]));
}

function isListItem(value: unknown): boolean {
  return isRecord(value) && isNonEmptyString(value.libraryItemId) && isNonEmptyString(value.name)
    && (value.state === null || ITEM_STATES.has(value.state)) && isNullableDate(value.dueOn)
    && isNullableString(value.controlId) && isNullableString(value.controlTitle) && isNullableString(value.itemId);
}

function isReadyRequest(value: unknown): value is ReadyRequest {
  return isRecord(value) && isNonEmptyString(value.id) && isNonEmptyString(value.key)
    && isNonEmptyString(value.title) && typeof value.detail === "string" && KINDS.has(value.kind)
    && READINESS.has(value.readiness) && Array.isArray(value.items) && value.items.every(isListItem);
}

/** The starter request lists this build ships, with how ready the workspace is for each. */
export async function listStarterLists(signal: AbortSignal): Promise<AuditRequestListSummary[]> {
  const payload = await fetchJson("/api/audit-request-lists", { method: "GET", signal });
  if (!isRecord(payload) || !isMember(payload.access)
    || !Array.isArray(payload.lists) || !payload.lists.every(isListSummary)) {
    throw new Error("Invalid starter request lists");
  }
  return payload.lists;
}

/** One starter list, every request with how ready the workspace is to answer it. */
export async function readStarterList(listId: string, signal: AbortSignal): Promise<AuditRequestListReadiness> {
  const payload = await fetchJson(`/api/audit-request-lists/${encodeURIComponent(listId)}`, { method: "GET", signal });
  const requests: unknown = isRecord(payload) ? payload.requests : undefined;
  if (!isRecord(payload) || !isMember(payload.access) || !isListSummary(payload) || payload.id !== listId
    || !Array.isArray(requests) || !requests.every(isReadyRequest)) {
    throw new Error("Invalid starter request list");
  }
  return payload as AuditRequestListReadiness;
}
