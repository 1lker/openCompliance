import { i18n } from "../i18n";
import { useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { isCheckId } from "../evidence/exceptionRoute";
import { parsePeopleRoute } from "../people-register/route";
import { isProgramRecordId } from "../program-scope/transport";
import { isValidId } from "../shared/decoders";
import { viewSearchForLocation } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { sessionScopeKey } from "../shared/access";
import type { RecordCommand } from "../ui/CommandMenu";
import { RECENT_PREFIX } from "./recentStorage";

const t = i18n.getFixedT(null, "shell-home");

const LIMIT = 8;

/** How many rows each of the menu's two opening lists shows, so `Create` stays in sight under them. */
export const OPENING_ROWS = 3;

// Remember visits from register rows and deep links as well as command selections.
function openedRecord(search: string): string | undefined {
  const params = new URLSearchParams(search);
  const peek = params.get("peek");
  const view = params.get("view");
  function record(kind: string, id: string | null) {
    const valid = kind === "evidence" ? isCheckId(id) : kind === "finding" ? isValidId(id) : isProgramRecordId(id);
    return valid ? `record:${kind}:${id}` : undefined;
  }
  switch (view) {
    case "evidence": return record("evidence", params.get("check"));
    case "access-reviews": return record("access-review", params.get("review"));
    case "my-work": return peek?.startsWith("ad_hoc_task:") && isProgramRecordId(peek.slice(12)) ? `record:task:${peek}` : undefined;
    case "people": {
      const route = parsePeopleRoute(search);
      return route.tab === "people" ? record("person", route.peek) : undefined;
    }
    case "findings": return record("finding", params.get("finding") ?? peek);
    case "policies": return record("policy", params.get("policyId") ?? params.get("policy"));
    case "controls": return record("control", peek?.startsWith("control:") ? peek.slice(8) : params.get("controlId") ?? params.get("control"));
    case "risk-register":
    case "vendors":
    case "incidents": {
      const kind = view === "risk-register" ? "risk" : view.slice(0, -1);
      return record(kind, peek?.startsWith(`${kind}:`) ? peek.slice(kind.length + 1) : params.get(kind));
    }
  }
}

/** The id in the menu of the record a link opens, or nothing when it opens a list or a page of its own. */
export function recordAtHref(href: string): string | undefined {
  const { pathname, search } = new URL(href, window.location.origin);
  return openedRecord(viewSearchForLocation(pathname, search));
}

export function readRecent(key: string): string[] {
  try {
    const ids: unknown = JSON.parse(localStorage.getItem(key) ?? "[]");
    return Array.isArray(ids) ? ids.filter((id) => typeof id === "string").slice(0, LIMIT) : [];
  } catch {
    return [];
  }
}

/** Kinds whose record can be read by its id without the server writing that read into Activity. */
const UNRECORDED_READS = ["control", "risk", "policy", "person", "access-review", "task"];
/** Kinds whose read is written into Activity only when the member is an external reviewer. */
const REVIEWER_RECORDED_READS = ["vendor", "incident"];

/**
 * The records on this device that the menu may read before anything is typed, newest first and without the one that is
 * open now. Reading a test or a finding, or for a reviewer a vendor or an incident, records that the member viewed it,
 * so those wait for typed words: the menu must not put a view nobody made into Activity.
 */
export function recentToRead(key: string, openId: string | undefined, access: WorkspaceAccess) {
  return readRecent(key).flatMap((id) => {
    const [, slug = "", recordId = ""] = id === openId ? [] : /^record:([a-z-]+):(.+)$/.exec(id) ?? [];
    const isUnrecorded = UNRECORDED_READS.includes(slug)
      || (access.role !== "reviewer" && REVIEWER_RECORDED_READS.includes(slug));
    return isUnrecorded ? [{ slug, recordId }] : [];
  });
}

/** The key of the member's own list, which this keeps up to date, and the record the address has open now. */
export function useRecentKey(access: WorkspaceAccess | undefined) {
  const { search, verifyingNavigation } = useWorkspaceRoute();
  const key = access ? `${RECENT_PREFIX}${JSON.stringify(sessionScopeKey(access))}` : undefined;
  const id = openedRecord(search);
  useEffect(() => {
    if (!key || !id || verifyingNavigation) return;
    try {
      const ids = [id, ...readRecent(key).filter((other) => other !== id)];
      localStorage.setItem(key, JSON.stringify(ids.slice(0, LIMIT)));
    } catch {
      // Storage may be disabled or full. Search still works.
    }
  }, [id, key, verifyingNavigation]);
  return { key, openId: id };
}

// Storage only determines order. Labels and destinations always come from current, allowed results.
export function groupRecent(key: string, records: RecordCommand[]): RecordCommand[] {
  const remaining = new Map(records.map((record) => [record.id, record]));
  const recent: RecordCommand[] = [];
  for (const id of readRecent(key)) {
    const record = remaining.get(id);
    if (!record) continue;
    remaining.delete(id);
    recent.push(asRecent(record));
  }
  return [...recent, ...remaining.values()];
}

/** The record under `Recently opened`, where its register's name moves from the heading to the row. */
export function asRecent(record: RecordCommand): RecordCommand {
  return { ...record, group: t("states.recentlyOpened"), hint: record.hint ? `${record.group} · ${record.hint}` : record.group };
}
