import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { personOf, type OptionalPeople } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";

type Schemas = components["schemas"];
type Query = paths["/api/workspace/readiness/evidence-requests"]["get"]["parameters"]["query"];
export type OverdueScope = Schemas["OverdueScope"];
export type OverduePage = Omit<Schemas["OverdueEvidenceRequests"], "requests"> & { requests: OverdueRequest[] };
/** `assignee` is absent from older releases, which send only the member ID. */
export type OverdueRequest = OptionalPeople<Schemas["OverdueEvidenceRequest"], "assignee">;
type Cursor = Schemas["OverdueCursor"];

function record(value: unknown) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function validText(value: unknown, max: number): value is string {
  return typeof value === "string" && Boolean(value) && [...value].length <= max && !value.includes("\0");
}

function compareIds(left: string, right: string) {
  return BigInt(left) - BigInt(right);
}

function compare(left: Cursor, right: Cursor) {
  if (left.dueOn !== right.dueOn) return left.dueOn < right.dueOn ? -1n : 1n;
  return compareIds(left.id, right.id) || compareIds(left.controlId, right.controlId);
}

function decodeCursor(value: unknown, asOf: string): Cursor {
  const { dueOn, id, controlId } = record(value);
  if (!isControlDate(dueOn) || dueOn >= asOf || !isProgramRecordId(id) || !isProgramRecordId(controlId)) throw new ControlScopeError();
  return { dueOn, id, controlId };
}

function decodeRequest(value: unknown, asOf: string, mine?: string): OverdueRequest {
  const { controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive, requestedAt, requestedByMemberId } = record(value);
  if (typeof controlRevision !== "number" || !Number.isInteger(controlRevision) || controlRevision < 1 || controlRevision > 2147483647
    || !validText(controlTitle, 160) || !validText(prompt, 2000) || !isValidMemberId(assigneeMemberId)
    || (mine !== undefined && assigneeMemberId !== mine) || typeof assigneeActive !== "boolean"
    || !isValidMemberId(requestedByMemberId) || typeof requestedAt !== "string" || !Number.isFinite(Date.parse(requestedAt))) {
    throw new ControlScopeError();
  }
  const assignee = personOf(record(value).assignee, assigneeMemberId);
  if (assignee === undefined) throw new ControlScopeError();
  return {
    ...decodeCursor(value, asOf), controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive, requestedAt, requestedByMemberId,
    ...(assignee ? { assignee } : {}),
  };
}

export async function listOverdueEvidence(access: WorkspaceAccess, scope: OverdueScope, after: Cursor | null, signal: AbortSignal): Promise<OverduePage> {
  const query: NonNullable<Query> = after ? { scope, afterDueOn: after.dueOn, afterId: after.id, afterControlId: after.controlId } : { scope };
  const { payload, status } = await requestControlResponse(`/api/workspace/readiness/evidence-requests?${new URLSearchParams(query)}`, access, { signal });
  const { asOf, requests, totalOverdue, nextAfter } = payload;
  if (status !== 200 || payload.scope !== scope || !isControlDate(asOf) || !Array.isArray(requests) || requests.length > 30
    || typeof totalOverdue !== "number" || !Number.isSafeInteger(totalOverdue) || totalOverdue < requests.length) throw new ControlScopeError();
  const rows = requests.map((value) => decodeRequest(value, asOf, scope === "mine" ? access.memberId : undefined));
  let previous = after;
  for (const row of rows) {
    if (previous && compare(row, previous) <= 0n) throw new ControlScopeError();
    previous = row;
  }
  const cursor = nextAfter === null ? null : decodeCursor(nextAfter, asOf);
  const last = rows.at(-1);
  if (cursor && (!last || compare(cursor, last) !== 0n)) throw new ControlScopeError();
  if (!after && (cursor ? rows.length >= totalOverdue : rows.length !== totalOverdue)) throw new ControlScopeError();
  return { access, scope, asOf, totalOverdue, requests: rows, nextAfter: cursor };
}

export function evidenceRequestHref(controlId: string, requestId: string) {
  return workspaceHref("controls", { control: controlId, request: requestId });
}
