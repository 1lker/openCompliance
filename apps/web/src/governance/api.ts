import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlPayload, requestWorkspaceRoleResponse, isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { sessionScopeKey } from "../shared/access";
import { isPositiveSafeInteger, isRecord, isTimestamp, isValidId, isValidText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, RECOVERY_MINUTES_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";

export type Revision = components["schemas"]["GovernanceRevision"];
export type Kind = Revision["kind"];
export type Write = components["schemas"]["WriteGovernance"];
export const statuses = {
  obligation: ["active", "not_applicable", "retired"],
  ai_system: ["planned", "in_development", "in_use", "retired"],
  process: ["active", "retired"],
} as const;
export const kinds = ["obligation", "ai_system", "process"] as const satisfies readonly Kind[];
/** The `tab` parameter each register is opened with; obligations are the first tab and need none. */
export const tabs: Record<Kind, string | undefined> = { obligation: undefined, ai_system: "ai-systems", process: "business-impact" };
/** The parameters that open a register's tab, for `workspaceHref("governance", …)`. */
export function tabParams(kind: Kind): Record<string, string> {
  const tab = tabs[kind];
  return tab ? { tab } : {};
}
/** How badly a stopped process hurts, worst first. */
export const impactLevels = ["critical", "high", "medium", "low"] as const;
export const levels = ["unacceptable", "high", "limited", "minimal", "not_assessed"];
export const relations = ["controls", "risks", "policies", "vendors", "activities"] as const;
export type Relation = typeof relations[number];
/** Everything a record can link: the relations, and the assets a process runs on. */
export const linkGroups = ["assets", ...relations] as const;
export type LinkGroup = typeof linkGroups[number];
export type Named = Revision["links"][number];
export type Filters = { owner?: string; status?: string; due?: string; engagement?: string };
const path = "/api/governance";

export const fields = {
  obligation: ["title", "source", "requirement"],
  ai_system: ["title", "provider", "purpose", "riskCategory", "dataUsed"],
  process: ["title"],
} as const;
export type Field = typeof fields[Kind][number];
export function maximum(key: Field) {
  return key === "title" || key === "source" || key === "provider" || key === "riskCategory" ? TITLE_MAX : TEXT_MAX;
}

export function safeSource(value: string) {
  try {
    const url = new URL(value);
    return /^https?:$/i.test(url.protocol) && !url.username && !url.password && !/\s/.test(value)
      && new TextEncoder().encode(value).length <= 2000;
  } catch { return false; }
}

function namedLinks(value: unknown): value is Named[] {
  return Array.isArray(value) && value.length <= LINKED_ITEMS_MAX
    && value.every(link => isRecord(link) && isProgramRecordId(link.id) && isValidText(link.title, TITLE_MAX));
}

const isMinutes = (value: unknown) => isPositiveSafeInteger(value) && value <= RECOVERY_MINUTES_MAX;
const isOptionalMinutes = (value: unknown) => value == null || value === 0 || isMinutes(value);

/** A process says how bad a stop is and how long it may last; its exercises say what was measured. */
function validProcess(details: unknown, exercises: unknown) {
  return isRecord(details) && impactLevels.some(level => level === details.impactLevel)
    && isValidText(details.impact, TEXT_MAX) && isMinutes(details.tolerableMinutes)
    && isOptionalMinutes(details.recoveryTimeMinutes) && isOptionalMinutes(details.recoveryPointMinutes)
    && (exercises === undefined || (Array.isArray(exercises) && exercises.every(exercise => isRecord(exercise)
      && isProgramRecordId(exercise.id) && isValidText(exercise.title, TITLE_MAX) && isTimestamp(exercise.startedAt)
      && isOptionalMinutes(exercise.recoveryTimeMinutes) && isOptionalMinutes(exercise.recoveryPointMinutes))));
}

export function valid(record: unknown, kind: Kind): record is Revision {
  if (!isRecord(record) || !isRecord(record.related)
    || !["none", "due_today", "due_soon", "overdue"].includes(String(record.reviewState))) return false;
  const { related, details } = record;
  if (details !== null && (!isRecord(details) || !statuses[kind].some(status => status === details.status)
    || (details.sourceUrl != null && (typeof details.sourceUrl !== "string" || !safeSource(details.sourceUrl)))
    || [details.nextReview, details.lastReviewed].some(day => day != null && !isControlDate(day)))) return false;
  if (kind === "process" && !validProcess(details, record.exercises)) return false;
  return isRecord(record) && isProgramRecordId(record.id) && record.kind === kind
    && isPositiveSafeInteger(record.revision) && isTimestamp(record.recordedAt)
    && fields[kind].every(key => isValidText(record[key], maximum(key)))
    && [record.owner, record.actor].every(person => isRecord(person) && isValidId(person.id) && isPersonOf(person, person.id))
    && namedLinks(record.links) && relations.every(key => namedLinks(related[key]));
}

export function decodePin(value: unknown) {
  const kind = isRecord(value) ? kinds.find(name => name === value.kind) : undefined;
  if (!kind || !valid(value, kind)) throw new ControlScopeError();
  return value;
}

export function listKey(access: WorkspaceAccess, kind: Kind) {
  return ["governance", sessionScopeKey(access), kind, "list"] as const;
}

export function records(access: WorkspaceAccess, kind: Kind, page: number, q: string, id?: string, filters: Filters = {}) {
  const params = new URLSearchParams({ kind, page: String(page - 1) });
  if (q) params.set("q", q);
  if (id) params.set("record", id);
  for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
  return queryOptions({
    queryKey: id ? ["governance", sessionScopeKey(access), kind, "record", id, filters.engagement] : [...listKey(access, kind), page, q, filters],
    queryFn: async ({ signal }) => {
      return readRegister(access, kind, params, signal, id);
    },
  });
}

export async function save(access: WorkspaceAccess, id: string | undefined, input: Write) {
  const result = await requestControlPayload(id ? path + "/" + id : path, access, {
    method: id ? "PUT" : "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  if (!isProgramRecordId(result.id) || (id && result.id !== id)
    || result.revision !== (input.expectedRevision ?? 0) + 1) throw new ControlScopeError();
  return result.id;
}

export async function readRegister(access: WorkspaceAccess, kind: Kind, params: URLSearchParams, signal: AbortSignal, id?: string) {
  const { payload } = await requestWorkspaceRoleResponse(path + "?" + params, access, access.role, { signal });
  if (!Array.isArray(payload.records) || typeof payload.hasMore !== "boolean"
    || (id && payload.records.length !== 1)) throw new ControlScopeError();
  const items = payload.records.map((record: unknown) => {
    if (!valid(record, kind) || (id && id !== record.id)) throw new ControlScopeError();
    return record;
  });
  if (!Array.isArray(payload.owners)) throw new ControlScopeError();
  const owners = payload.owners.map((person: unknown) => {
    if (!isRecord(person) || !isValidId(person.id) || !isPersonOf(person, person.id)) throw new ControlScopeError();
    return person;
  });
  return { items, owners, hasMore: payload.hasMore };
}
