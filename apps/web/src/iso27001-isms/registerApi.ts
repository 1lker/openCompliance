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
import { Iso27001ScopeError, requestScopedJson } from "./transport";

export const registers = {
  context: { label: "Context issues (4.1)", noun: "issue", title: "Internal or external issue", details: "How it affects the business", response: "How we plan to respond" },
  parties: { label: "Interested parties (4.2)", noun: "party", title: "Person or group", details: "What they require", response: "Commitments we will meet and how" },
  roles: { label: "Roles and competence (5.3 and 7.2)", noun: "role", title: "Role", details: "Responsibilities and decision authority", response: "Skills needed and how we verify them" },
  metrics: { label: "Measurement metrics (9.1)", noun: "metric", title: "Metric", details: "Data source, calculation and frequency", response: "Target and how results are evaluated" },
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
    && Array.isArray(value.controls) && value.controls.length <= LINKED_ITEMS_MAX
    && value.controls.every(c => isRecord(c) && isProgramRecordId(c.id) && isNonEmptyString(c.title));
}

const path = "/api/iso-27001/registers";

function registerKey(access: WorkspaceAccess, kind: Kind, history?: string) {
  return [...iso27001IsmsKeys.all(access), "registers", kind, history ?? "list"] as const;
}

export function refreshRegister(client: QueryClient, access: WorkspaceAccess, kind: Kind, id: string) {
  // A changed review date or status can move a row between pages and filtered lists.
  void client.invalidateQueries({ queryKey: iso27001IsmsKeys.readinessRoot(access) });
  void client.invalidateQueries({ queryKey: registerKey(access, kind) });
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

export async function saveRevision(access: WorkspaceAccess, kind: Kind, existing: Revision | null,
  draft: Draft, requestId: string, signal: AbortSignal) {
  const { controls, note, ...fields } = draft;
  const { record } = await requestScopedJson(existing ? path + "/" + existing.id : path, access, {
    method: existing ? "PUT" : "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...fields, kind, requestId, workspaceId: access.workspaceId, memberId: access.memberId,
      expectedRevision: existing?.revision, linkedControlIds: controls.map(c => c.id), reviewNote: note || undefined,
    }),
  }, signal);
  if (!isProgramRecordId(record.id) || (existing && record.id !== existing.id)
    || record.revision !== (existing?.revision ?? 0) + 1) {
    throw new Iso27001ScopeError("Invalid register receipt");
  }
  return record.id;
}
