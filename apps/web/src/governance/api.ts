import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { sessionScopeKey } from "../shared/access";
import { isPositiveSafeInteger, isRecord, isTimestamp, isValidId, isValidText } from "../shared/decoders";
import { LINKED_ITEMS_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";

export type Revision = components["schemas"]["GovernanceRevision"];
export type Kind = Revision["kind"];
export type Write = components["schemas"]["WriteGovernance"];
const path = "/api/governance";

export const fields = {
  obligation: ["title", "source", "requirement"],
  ai_system: ["title", "provider", "purpose", "riskCategory", "dataUsed"],
} as const;
export type Field = typeof fields[Kind][number];
export function maximum(key: Field) {
  return key === "title" || key === "source" || key === "provider" || key === "riskCategory" ? TITLE_MAX : TEXT_MAX;
}

function valid(record: unknown, kind: Kind): record is Revision {
  return isRecord(record) && isProgramRecordId(record.id) && record.kind === kind
    && isPositiveSafeInteger(record.revision) && isTimestamp(record.recordedAt)
    && fields[kind].every(key => isValidText(record[key], maximum(key)))
    && [record.owner, record.actor].every(person => isRecord(person) && isValidId(person.id) && isPersonOf(person, person.id))
    && Array.isArray(record.links) && record.links.length <= LINKED_ITEMS_MAX
    && record.links.every(link => isRecord(link) && isProgramRecordId(link.id) && isValidText(link.title, TITLE_MAX));
}

export function listKey(access: WorkspaceAccess, kind: Kind) {
  return ["governance", sessionScopeKey(access), kind, "list"] as const;
}

export function records(access: WorkspaceAccess, kind: Kind, page: number, q: string, id?: string) {
  const params = new URLSearchParams({ kind, page: String(page - 1) });
  if (q) params.set("q", q);
  if (id) params.set("record", id);
  return queryOptions({
    queryKey: id ? ["governance", sessionScopeKey(access), kind, "record", id] : [...listKey(access, kind), page, q],
    queryFn: async ({ signal }) => {
      const payload = await requestControlPayload(path + "?" + params, access, { signal });
      if (!Array.isArray(payload.records) || typeof payload.hasMore !== "boolean"
        || (id && payload.records.length !== 1)) throw new ControlScopeError();
      const items = payload.records.map((record: unknown) => {
        if (!valid(record, kind) || (id && id !== record.id)) throw new ControlScopeError();
        return record;
      });
      return { items, hasMore: payload.hasMore };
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
