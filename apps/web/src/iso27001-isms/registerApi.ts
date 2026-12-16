import { queryOptions, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { isPersonOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { isNonEmptyString, isOneOf, isPositiveSafeInteger, isRecord, isTimestamp, isValidId, isValidText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";
import type { NamedControl } from "../ui/pickers/ControlPicker";
import { iso27001IsmsKeys } from "./queries";
import { approvalKey } from "./registerApprovalApi";
import { Iso27001ScopeError, requestScopedJson } from "./transport";

export const registers = {
  context: { label: "Context issues (4.1)", noun: "issue", plural: "issues", title: "Internal or external issue", details: "How it affects the business", response: "How we plan to respond" },
  parties: { label: "Interested parties (4.2)", noun: "party", plural: "parties", title: "Person or group", details: "What they require", response: "Commitments we will meet and how" },
  roles: { label: "Roles and competence (5.3 and 7.2)", noun: "role", plural: "roles", title: "Role", details: "Responsibilities and decision authority", response: "Skills needed and how we verify them" },
  metrics: { label: "Measurement metrics (9.1)", noun: "metric", plural: "metrics", title: "Metric", details: "Data source, calculation and frequency", response: "Target and how results are evaluated" },
  software: { label: "Approved software (Annex A 5.9, 5.23 and 8.19)", noun: "software", plural: "software", title: "Software or service", details: "What it is used for", response: "Approval conditions and the data it holds" },
  continuity: { label: "Continuity dependencies (Annex A 5.29 and 5.30)", noun: "dependency", plural: "dependencies", title: "Dependency", details: "What stops when it is unavailable", response: "Fallback and recovery target" },
};
export type Kind = keyof typeof registers;
export const kinds = Object.keys(registers) as Kind[];
export const statuses = ["draft", "active", "retired"] as const;
export type Status = typeof statuses[number];
export const statusOptions = statuses.map(value => ({ value, label: value[0]!.toUpperCase() + value.slice(1) }));

export type Revision = {
  kind: Kind;
  id: string;
  revision: number;
  title: string;
  details: string;
  response: string;
  owner: PersonRecord;
  reviewOn: string;
  overdue: boolean;
  status: Status;
  controls: NamedControl[];
  reviewNote: string | null;
  /** The suggestion the record was created from: `profile:<answer>` or `vendor:<id>`. */
  source: string | null;
  actor: PersonRecord;
  recordedAt: string;
}

function person(value: unknown): value is PersonRecord {
  return isRecord(value) && isValidId(value.id) && isPersonOf(value, value.id);
}

function validRevision(value: unknown, kind: Kind): value is Revision {
  return isRecord(value) && value.kind === kind && isProgramRecordId(value.id)
    && isPositiveSafeInteger(value.revision) && isValidText(value.title, TITLE_MAX)
    && isValidText(value.details, TEXT_MAX) && isValidText(value.response, TEXT_MAX)
    && person(value.owner) && person(value.actor) && isTimestamp(value.recordedAt)
    && typeof value.overdue === "boolean" && isControlDate(value.reviewOn) && isOneOf(statuses, value.status)
    && (value.reviewNote === null || isValidText(value.reviewNote, TEXT_MAX))
    && (value.source === null || isSource(value.source))
    && Array.isArray(value.controls) && value.controls.length <= LINKED_ITEMS_MAX
    && value.controls.every(c => isRecord(c) && isProgramRecordId(c.id) && isNonEmptyString(c.title));
}

const SOURCE = /^(profile:[a-z][a-z0-9_]{0,40}(:[a-z][a-z0-9_]{0,40})?|vendor:[1-9][0-9]{0,18})$/;

function isSource(value: unknown): value is string {
  return typeof value === "string" && SOURCE.test(value);
}

const path = "/api/iso-27001/registers";

function registerKey(access: WorkspaceAccess, kind: Kind, history?: string) {
  return [...iso27001IsmsKeys.all(access), "registers", kind, history ?? "list"] as const;
}

export function refreshRegister(client: QueryClient, access: WorkspaceAccess, kind: Kind, id: string) {
  // A changed review date or status can move a row between pages and filtered lists.
  void client.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
  void client.invalidateQueries({ queryKey: registerKey(access, kind) });
  void client.invalidateQueries({ queryKey: approvalKey(access, kind) });
  client.removeQueries({ queryKey: registerKey(access, kind, id), type: "inactive" });
}

export function registerPage(access: WorkspaceAccess, kind: Kind, page: number, filters: { history?: string; q?: string; status?: Status }) {
  const params = new URLSearchParams({ kind, page: String(page), ...filters });
  return queryOptions({
    queryKey: [...registerKey(access, kind, filters.history), params.toString()],
    queryFn: async ({ signal }) => {
      const { record } = await requestScopedJson(path + "?" + params, access, {}, signal);
      if (!Array.isArray(record.records) || typeof record.hasMore !== "boolean"
        || (filters.history && !record.records.length)) {
        throw new Iso27001ScopeError("Invalid register page");
      }
      const records = record.records.map((item: unknown) => {
        if (!validRevision(item, kind) || (filters.history && item.id !== filters.history)) {
          throw new Iso27001ScopeError("Invalid register revision");
        }
        return item;
      });
      return { records, hasMore: record.hasMore };
    },
  });
}

export type Draft = Pick<Revision, "title" | "details" | "response" | "reviewOn" | "status" | "controls"> & {
  ownerMemberId: string;
  note: string;
};

export type Suggestion = {
  source: string;
  title: string;
  details: string;
  response: string;
  vendor: { id: string; name: string } | null;
  owner: PersonRecord | null;
  dismissed: boolean;
};

function validSuggestion(value: unknown): value is Suggestion {
  return isRecord(value) && isSource(value.source) && isValidText(value.title, TITLE_MAX)
    && isValidText(value.details, TEXT_MAX) && isValidText(value.response, TEXT_MAX)
    && typeof value.dismissed === "boolean" && (value.owner === null || person(value.owner))
    && (value.vendor === null || (isRecord(value.vendor) && isProgramRecordId(value.vendor.id)
      && isNonEmptyString(value.vendor.name) && value.source === "vendor:" + value.vendor.id));
}

export function suggestionsKey(access: WorkspaceAccess, kind: Kind) {
  return [...iso27001IsmsKeys.all(access), "registers", kind, "suggestions"] as const;
}

export function registerSuggestions(access: WorkspaceAccess, kind: Kind) {
  return queryOptions({
    queryKey: suggestionsKey(access, kind),
    queryFn: async ({ signal }) => {
      const { record } = await requestScopedJson(path + "/suggestions?kind=" + kind, access, {}, signal);
      if (!Array.isArray(record.suggestions) || !record.suggestions.every(validSuggestion)) {
        throw new Iso27001ScopeError("Invalid register suggestions");
      }
      return record.suggestions as Suggestion[];
    },
  });
}

export async function setSuggestionDismissed(access: WorkspaceAccess, kind: Kind, source: string, dismissed: boolean,
  signal: AbortSignal) {
  const { record } = await requestScopedJson(path + "/suggestions/dismissals", access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, kind, source, dismissed }),
  }, signal);
  if (record.source !== source || record.dismissed !== dismissed) {
    throw new Iso27001ScopeError("Invalid suggestion receipt");
  }
}

export async function saveRevision(access: WorkspaceAccess, kind: Kind, existing: Revision | null,
  draft: Draft, requestId: string, signal: AbortSignal, source?: string) {
  const { controls, note, ...fields } = draft;
  const { record } = await requestScopedJson(existing ? path + "/" + existing.id : path, access, {
    method: existing ? "PUT" : "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...fields, kind, requestId, workspaceId: access.workspaceId, memberId: access.memberId,
      expectedRevision: existing?.revision, linkedControlIds: controls.map(c => c.id), reviewNote: note || undefined,
      source: existing ? undefined : source,
    }),
  }, signal);
  if (!isProgramRecordId(record.id) || (existing && record.id !== existing.id)
    || record.revision !== (existing?.revision ?? 0) + 1) {
    throw new Iso27001ScopeError("Invalid register receipt");
  }
  return record.id;
}
