import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { REVIEW_DECISIONS } from "../controls/evidenceRequestTransport";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import {
  codePointLength,
  isNonNegativeSafeInteger,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
} from "../shared/decoders";
import { EXTERNAL_CODE_MAX, REGISTER_PAGE_SIZE, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";
import {
  REGISTER_STATES,
  registerFilterFields,
  registerQuery,
  type RegisterFilters,
  type RegisterRoute,
  type RegisterState,
} from "./route";

type Schemas = components["schemas"];
export type RegisterCounts = Schemas["RegisterCounts"];
export type RegisterOption = { id: string; label: string };
/** An active framework pack for the filter, with the framework it belongs to when it is one part of a framework. */
export type RegisterFrameworkOption = RegisterOption & { group: { key: string; name: string } };
export type RegisterRequest = Omit<Schemas["RegisterRequest"], "assignee"> & { assignee: PersonRecord };
export type EvidenceRegister = {
  asOf: string;
  counts: RegisterCounts;
  matching: number;
  /** The matching requests that wait for a submission, on every page: the ones "Select all matching" takes. */
  awaitingMatching: number;
  requests: RegisterRequest[];
  nextAfter: Schemas["RegisterCursor"] | null;
  owners: PersonRecord[];
  controls: RegisterOption[];
  frameworks: RegisterFrameworkOption[];
};
export type RequestKey = Schemas["RegisterRequestKey"];
export type BulkOutcome = Pick<Schemas["BulkOutcome"], "updated" | "skipped" | "remaining" | "nextAfter" | "fingerprint">;
/** Where a run over the filters stands: the last request a call reached, and the fingerprint of the requests after it. */
export type RunCursor = { after: RequestKey; fingerprint: string };
/**
 * The requests a bulk action names: up to a page of them, or the requests the filters match that wait for a submission.
 * A call over the filters takes a page of those after `cursor`, of which the caller expects `count`.
 */
export type BulkTarget =
  | { requests: readonly RequestKey[] }
  | { matching: RegisterFilters; count: number; cursor: RunCursor | null };

/** A fingerprint as the API writes one: a SHA-256 digest in lowercase hex. */
const FINGERPRINT = /^[0-9a-f]{64}$/;

/** The key a selection holds for one request: its control and its own ID. */
export function requestKey(request: Pick<RegisterRequest, "controlId" | "id">): string {
  return `${request.controlId}:${request.id}`;
}

function record(value: unknown) {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

function count(value: unknown): number {
  if (!isNonNegativeSafeInteger(value)) throw new ControlScopeError();
  return value;
}

function text(value: unknown, max: number): string {
  if (typeof value !== "string" || value.length === 0 || codePointLength(value) > max) throw new ControlScopeError();
  return value;
}

function decodeCounts(value: unknown): RegisterCounts {
  const { collected, dueSoon, overdue, stale, notAccepted, neverProvided, total } = record(value);
  const counts = {
    collected: count(collected), dueSoon: count(dueSoon), overdue: count(overdue),
    stale: count(stale), notAccepted: count(notAccepted), neverProvided: count(neverProvided), total: count(total),
  };
  if (counts.collected + counts.dueSoon + counts.overdue + counts.stale + counts.notAccepted + counts.neverProvided !== counts.total) {
    throw new ControlScopeError();
  }
  return counts;
}

function decodeRequest(value: unknown): RegisterRequest {
  const row = record(value);
  const { id, controlId, controlRevision, assigneeMemberId, assigneeActive, dueOn, state, awaitingSubmission, lastSubmittedAt, lastDecision } = row;
  if (!isProgramRecordId(id) || !isProgramRecordId(controlId) || !isPositiveSafeInteger(controlRevision)
    || !isValidMemberId(assigneeMemberId)
    || typeof assigneeActive !== "boolean" || !isControlDate(dueOn) || typeof awaitingSubmission !== "boolean"
    || !REGISTER_STATES.includes(state as RegisterState)
    || !isNullableTimestamp(lastSubmittedAt)
    || !(lastDecision === null || (lastSubmittedAt !== null && REVIEW_DECISIONS.has(lastDecision)))
    || !Array.isArray(row.requirements)) {
    throw new ControlScopeError();
  }
  const assignee = personOf(row.assignee, assigneeMemberId);
  if (!assignee) throw new ControlScopeError();
  return {
    id, controlId, controlRevision, controlTitle: text(row.controlTitle, TITLE_MAX), prompt: text(row.prompt, TEXT_MAX),
    assigneeMemberId, assigneeActive, assignee, dueOn, state: state as RegisterState, awaitingSubmission,
    lastSubmittedAt, lastDecision: lastDecision as RegisterRequest["lastDecision"],
    requirements: row.requirements.map((requirement) => {
      const { packId, framework, slug, origin, identifier } = record(requirement);
      if (!isProgramRecordId(packId)) throw new ControlScopeError();
      return {
        packId, framework: text(framework, TITLE_MAX), slug: typeof slug === "string" ? slug : "",
        origin: origin === "shipped" ? "shipped" : "custom", identifier: text(identifier, EXTERNAL_CODE_MAX),
      };
    }),
  };
}

function decodeOptions(value: unknown, label: "title" | "name"): RegisterOption[] {
  if (!Array.isArray(value)) throw new ControlScopeError();
  return value.map((option) => {
    const fields = record(option);
    if (!isProgramRecordId(fields.id)) throw new ControlScopeError();
    return { id: fields.id, label: text(fields[label], TITLE_MAX) };
  });
}

/** One page of the register under the route's filters, earliest due first. */
export async function listEvidenceRegister(access: WorkspaceAccess, route: RegisterRoute, signal: AbortSignal): Promise<EvidenceRegister> {
  const query = registerQuery(route).toString();
  const { payload, status } = await requestControlResponse(
    `/api/workspace/evidence-requests${query ? `?${query}` : ""}`, access, { signal });
  const { asOf, matching, requests, nextAfter, owners } = payload;
  if (status !== 200 || !isControlDate(asOf) || !Array.isArray(requests) || requests.length > REGISTER_PAGE_SIZE || !Array.isArray(owners)) {
    throw new ControlScopeError();
  }
  const rows = requests.map(decodeRequest);
  let cursor: EvidenceRegister["nextAfter"] = null;
  if (nextAfter !== null) {
    const { dueOn, controlId, id } = record(nextAfter);
    const last = rows.at(-1);
    if (!isControlDate(dueOn) || !isProgramRecordId(controlId) || !isProgramRecordId(id)
      || !last || last.dueOn !== dueOn || last.controlId !== controlId || last.id !== id) throw new ControlScopeError();
    cursor = { dueOn, controlId, id };
  }
  const total = count(matching);
  const awaitingMatching = payload.awaitingMatching === undefined ? 0 : count(payload.awaitingMatching);
  if (awaitingMatching > total) throw new ControlScopeError();
  if (route.page === 1 && (cursor ? rows.length >= total : rows.length !== total)) throw new ControlScopeError();
  return {
    asOf,
    counts: decodeCounts(payload.counts),
    matching: total,
    awaitingMatching,
    requests: rows,
    nextAfter: cursor,
    owners: owners.map((owner) => {
      const memberId = record(owner).id;
      const person = isValidMemberId(memberId) ? personOf(owner, memberId) : undefined;
      if (!person) throw new ControlScopeError();
      return person;
    }),
    controls: decodeOptions(payload.controls, "title"),
    frameworks: decodeOptions(payload.frameworks, "name").map((option, index) => {
      const { slug, origin } = record((payload.frameworks as unknown[])[index]);
      const group = origin === "shipped" && typeof slug === "string" ? frameworkGroup(slug, option.label) : undefined;
      return { ...option, group: group?.part ? { key: group.key, name: group.name } : { key: option.id, name: option.label } };
    }),
  };
}

function decodeOutcome(payload: Record<string, unknown>, target: BulkTarget): BulkOutcome {
  const { updated, skipped } = payload;
  if (!Array.isArray(updated) || !Array.isArray(skipped)) throw new ControlScopeError();
  // A list names every request the answer may hold; filters name only how many.
  const known = "requests" in target ? new Set(target.requests.map((key) => `${key.controlId}:${key.id}`)) : null;
  const keys = (values: unknown[]) => values.map((value) => {
    const { controlId, id, reason } = record(value);
    if (!isProgramRecordId(controlId) || !isProgramRecordId(id) || (known && !known.has(`${controlId}:${id}`))) {
      throw new ControlScopeError();
    }
    return { controlId, id, reason };
  });
  const outcome: BulkOutcome = {
    updated: keys(updated).map(({ controlId, id }) => ({ controlId, id })),
    skipped: keys(skipped).map(({ controlId, id, reason }) => {
      if (reason !== "not_open" && reason !== "unchanged") throw new ControlScopeError();
      return { controlId, id, reason };
    }),
    remaining: null,
    nextAfter: null,
    fingerprint: null,
  };
  if ("requests" in target) return outcome;
  // A call over the filters takes a page of the requests it counted, or all of them when fewer remain, so every later
  // call expects fewer and a run always ends; while some remain, it names the last request it reached and the fingerprint
  // of the requests after it.
  const left = target.count - outcome.updated.length - outcome.skipped.length;
  if (left !== target.count - Math.min(target.count, REGISTER_PAGE_SIZE) || payload.remaining !== left) {
    throw new ControlScopeError();
  }
  if (left === 0) {
    if (payload.nextAfter !== null || payload.fingerprint !== null) throw new ControlScopeError();
    return { ...outcome, remaining: 0 };
  }
  const { controlId, id } = record(payload.nextAfter);
  const { fingerprint } = payload;
  if (!isProgramRecordId(controlId) || !isProgramRecordId(id) || typeof fingerprint !== "string" || !FINGERPRINT.test(fingerprint)) {
    throw new ControlScopeError();
  }
  return { ...outcome, remaining: left, nextAfter: { controlId, id }, fingerprint };
}

async function bulk(path: string, access: WorkspaceAccess, named: BulkTarget | readonly RequestKey[],
  body: Record<string, unknown>, requestId: string, signal: AbortSignal): Promise<BulkOutcome> {
  const target: BulkTarget = isKeyList(named) ? { requests: named } : named;
  const selection = "requests" in target
    ? { requests: target.requests }
    : { matching: { ...registerFilterFields(target.matching), count: target.count, ...(target.cursor ?? {}) } };
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...selection, ...body }),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeOutcome(payload, target);
}

function isKeyList(named: BulkTarget | readonly RequestKey[]): named is readonly RequestKey[] {
  return Array.isArray(named);
}

/** Moves every named request that waits for a submission to `assigneeMemberId`, with one reason. */
export function reassignRequests(access: WorkspaceAccess, target: BulkTarget | readonly RequestKey[], assigneeMemberId: string,
  reason: string, requestId: string, signal: AbortSignal) {
  return bulk("/api/workspace/evidence-requests/reassign", access, target, { assigneeMemberId, reason }, requestId, signal);
}

/** Gives every named request that waits for a submission the due date `dueOn`, with one reason. */
export function changeDueDates(access: WorkspaceAccess, target: BulkTarget | readonly RequestKey[], dueOn: string,
  reason: string, requestId: string, signal: AbortSignal) {
  return bulk("/api/workspace/evidence-requests/due-date", access, target, { dueOn, reason }, requestId, signal);
}
