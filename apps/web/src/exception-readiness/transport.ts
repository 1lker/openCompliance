import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";

type Schemas = components["schemas"];
type Query = NonNullable<paths["/api/workspace/readiness/exceptions"]["get"]["parameters"]["query"]>;
export type ExceptionPage = Schemas["ExceptionReadinessPage"];
export type ExceptionRow = Schemas["ExceptionReadinessRow"];
export type ExceptionScope = Schemas["ExceptionReadinessScope"];
type Counts = Schemas["ExceptionReadinessCounts"];
type Cursor = Schemas["ExceptionReadinessCursor"];

const utcTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,6}))?(?:Z|\+00:00)$/;
const digestPattern = /^sha256:[a-f0-9]{64}$/;

function record(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function utcTime(value: unknown): value is string {
  if (typeof value !== "string" || !utcTimestamp.test(value)) return false;
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 19) === value.slice(0, 19);
}

function micros(time: string) {
  const fraction = utcTimestamp.exec(time)?.[1] ?? "";
  return BigInt(Date.parse(time)) * 1000n + BigInt(fraction.padEnd(6, "0").slice(3));
}

export function isCheckId(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,256}$/.test(value) && value !== "." && value !== "..";
}

export function exceptionKey({ exceptionId, checkId }: Pick<Cursor, "exceptionId" | "checkId">) {
  return `${exceptionId}:${checkId}`;
}

export function exceptionHref({ checkId, evidenceRevisionDigest, exceptionId }: ExceptionRow) {
  return workspaceHref("evidence", { check: checkId, revision: evidenceRevisionDigest, exception: exceptionId });
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function decodeCounts(value: unknown): Counts {
  const { pending, approved, rejected, expired, lapsed, undecidable } = record(value);
  if (!count(pending) || !count(approved) || !count(rejected) || !count(expired) || !count(lapsed) || !count(undecidable)
    || !Number.isSafeInteger(pending + approved + rejected + expired + lapsed + undecidable)) throw new ControlScopeError();
  return { pending, approved, rejected, expired, lapsed, undecidable };
}

function decodeCursor(value: unknown): Cursor {
  const { expiresAt, exceptionId, checkId } = record(value);
  if (!utcTime(expiresAt) || !isProgramRecordId(exceptionId) || !isCheckId(checkId)) throw new ControlScopeError();
  return { expiresAt, exceptionId, checkId };
}

function compareCursor(left: Cursor, right: Cursor) {
  return micros(left.expiresAt) - micros(right.expiresAt) || BigInt(left.exceptionId) - BigInt(right.exceptionId)
    || (left.checkId === right.checkId ? 0n : left.checkId < right.checkId ? -1n : 1n);
}

function openState(state: ExceptionRow["state"]) {
  return state === "pending" || state === "approved";
}

function decodeRow(value: unknown, scope: ExceptionScope, asOf: string): ExceptionRow {
  const { checkTitle, evidenceRevisionDigest, ownerMemberId, owner: rawOwner, ownerActive, pinnedCheckResult, state, recordedDecision, hasVerifiedRetest } = record(value);
  const cursor = decodeCursor(value);
  const owner = personOf(rawOwner, typeof ownerMemberId === "string" ? ownerMemberId : null);
  if (typeof checkTitle !== "string" || !checkTitle.trim() || checkTitle.includes("\0") || typeof evidenceRevisionDigest !== "string"
    || !digestPattern.test(evidenceRevisionDigest) || !isValidMemberId(ownerMemberId) || !owner || typeof ownerActive !== "boolean"
    || pinnedCheckResult !== "failed" || typeof hasVerifiedRetest !== "boolean"
    || (state !== "pending" && state !== "approved" && state !== "rejected" && state !== "expired" && state !== "lapsed" && state !== "undecidable")
    || (recordedDecision !== null && recordedDecision !== "approved" && recordedDecision !== "rejected")) throw new ControlScopeError();
  const expired = micros(cursor.expiresAt) <= micros(asOf);
  if ((scope === "open") !== openState(state) || (openState(state) && expired) || ((state === "expired" || state === "lapsed") && !expired)
    || ((state === "pending" || state === "lapsed" || state === "undecidable") && recordedDecision !== null) || (state === "undecidable" && expired)
    || (state === "approved" && recordedDecision !== "approved")
    || ((state === "rejected") !== (recordedDecision === "rejected"))) throw new ControlScopeError();
  return { ...cursor, checkTitle, evidenceRevisionDigest, ownerMemberId, owner, ownerActive, pinnedCheckResult, state, recordedDecision, hasVerifiedRetest };
}

function scopeTotal(scope: ExceptionScope, counts: Counts) {
  return scope === "open" ? counts.pending + counts.approved : counts.rejected + counts.expired + counts.lapsed + counts.undecidable;
}

function fitsCounts(rows: ExceptionRow[], counts: Counts) {
  const remaining = { ...counts };
  return rows.every(({ state }) => --remaining[state] >= 0);
}

export async function listExceptionReadiness(access: WorkspaceAccess, scope: ExceptionScope, after: Cursor | null, signal: AbortSignal): Promise<ExceptionPage> {
  if (access.role !== "operator" || access.workspaceId === "demo") throw new ControlScopeError();
  const query: Query = after ? { scope, afterExpiresAt: after.expiresAt, afterExceptionId: after.exceptionId, afterCheckId: after.checkId } : { scope };
  const { payload, status } = await requestControlResponse(`/api/workspace/readiness/exceptions?${new URLSearchParams(query)}`, access, { signal });
  const { asOf, exceptions, nextAfter } = payload;
  const counts = decodeCounts(payload.counts);
  if (status !== 200 || payload.scope !== scope || !utcTime(asOf) || !Array.isArray(exceptions) || exceptions.length > 30) {
    throw new ControlScopeError();
  }
  const rows = exceptions.map((entry) => decodeRow(entry, scope, asOf));
  let previous = after;
  const keys = new Set<string>();
  for (const row of rows) {
    if ((previous && compareCursor(row, previous) <= 0n) || keys.has(exceptionKey(row))) throw new ControlScopeError();
    previous = row;
    keys.add(exceptionKey(row));
  }
  const next = nextAfter === null ? null : decodeCursor(nextAfter);
  const last = rows.at(-1);
  const total = scopeTotal(scope, counts);
  if (!fitsCounts(rows, counts) || (next && (!last || compareCursor(next, last) !== 0n || rows.length >= total))
    || (!after && !next && rows.length !== total)) throw new ControlScopeError();
  return { access, asOf, counts, exceptions: rows, scope, nextAfter: next };
}

export function appendExceptionPage(previous: ExceptionPage, next: ExceptionPage): ExceptionPage | undefined {
  const exceptions = [...previous.exceptions, ...next.exceptions];
  const total = scopeTotal(next.scope, next.counts);
  if (previous.scope !== next.scope || micros(next.asOf) < micros(previous.asOf)
    || !Object.entries(previous.counts).every(([state, number]) => next.counts[state as keyof Counts] === number)
    || previous.exceptions.some((row) => openState(row.state) && micros(row.expiresAt) <= micros(next.asOf))
    || !fitsCounts(exceptions, next.counts) || new Set(exceptions.map(exceptionKey)).size !== exceptions.length
    || (next.nextAfter ? exceptions.length >= total : exceptions.length !== total)) return undefined;
  return { ...next, exceptions };
}
