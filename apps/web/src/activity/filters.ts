import { isControlDate } from "../controls/transport";
import { workspaceHref } from "../routes/paths";

export type ActivityReadFilter = "exclude" | "include" | "only";

export const ACTIVITY_RECORD_TYPES = [
  { value: "control", label: "Control", supportsRecordId: true },
  { value: "policy", label: "Policy", supportsRecordId: true },
  { value: "document", label: "Document", supportsRecordId: true },
  { value: "check", label: "Check", supportsRecordId: true },
  { value: "engagement", label: "Audit engagement", supportsRecordId: true },
  { value: "finding", label: "External finding", supportsRecordId: true },
  { value: "statement", label: "Statement of Applicability", supportsRecordId: true },
  { value: "risk", label: "Risk", supportsRecordId: true },
  { value: "incident", label: "Incident", supportsRecordId: true },
  { value: "vulnerability", label: "Vulnerability", supportsRecordId: true },
  { value: "vendor", label: "Vendor", supportsRecordId: true },
  { value: "dsr", label: "Data subject request", supportsRecordId: true },
  { value: "governance", label: "Governance", supportsRecordId: true },
  { value: "change", label: "Change record", supportsRecordId: false },
  { value: "processing", label: "Processing activity", supportsRecordId: false },
  { value: "trust_center", label: "Trust Center", supportsRecordId: true },
  { value: "api_token", label: "API token", supportsRecordId: true },
  { value: "custom_rule", label: "Custom rule", supportsRecordId: true },
  { value: "member", label: "Member & sign-in", supportsRecordId: true },
  { value: "connector", label: "Connector", supportsRecordId: false },
  { value: "test", label: "Test", supportsRecordId: true },
  { value: "restore_drill", label: "Restore drill", supportsRecordId: true },
] as const;

export type ActivityRecordType = (typeof ACTIVITY_RECORD_TYPES)[number]["value"];

const recordTypeMap = new Map<string, (typeof ACTIVITY_RECORD_TYPES)[number]>(
  ACTIVITY_RECORD_TYPES.map((entry) => [entry.value, entry]),
);

export function isActivityRecordType(value: string): value is ActivityRecordType {
  return recordTypeMap.has(value);
}

export function activityRecordTypeLabel(value: ActivityRecordType): string {
  return recordTypeMap.get(value)?.label ?? value;
}

export function recordTypeSupportsRecordId(value: ActivityRecordType | null): boolean {
  return value !== null && (recordTypeMap.get(value)?.supportsRecordId ?? false);
}

export type ActivityFilters = {
  q: string;
  actors: string[];
  recordType: ActivityRecordType | null;
  recordId: string | null;
  kinds: string[];
  from: string | null;
  to: string | null;
  reads: ActivityReadFilter;
  peekId: string | null;
};

export const DEFAULT_ACTIVITY_FILTERS: ActivityFilters = {
  q: "",
  actors: [],
  recordType: null,
  recordId: null,
  kinds: [],
  from: null,
  to: null,
  reads: "exclude",
  peekId: null,
};

function readCsvList(params: URLSearchParams, key: string): string[] {
  const seen = new Set<string>();
  for (const entry of params.getAll(key)) {
    for (const part of entry.split(",")) {
      const trimmed = part.trim();
      if (trimmed) seen.add(trimmed);
    }
  }
  return [...seen].sort();
}

function readSingle(params: URLSearchParams, key: string): string | null {
  const raw = params.get(key)?.trim() ?? "";
  return raw ? raw : null;
}

export function parseActivitySearch(search: string, knownKinds: ReadonlySet<string>): ActivityFilters {
  const params = new URLSearchParams(search);
  const q = (params.get("q") ?? "").slice(0, 160);
  const actors = readCsvList(params, "actor").filter((id) => /^[a-z0-9_-]{1,64}$/.test(id));
  const rawType = readSingle(params, "recordType");
  const recordType = rawType && isActivityRecordType(rawType) ? rawType : null;
  const rawRecordId = readSingle(params, "recordId");
  const recordId = recordType && recordTypeSupportsRecordId(recordType) ? rawRecordId : null;
  const kinds = readCsvList(params, "kind").filter((kind) => knownKinds.has(kind));
  const rawFrom = readSingle(params, "from");
  const rawTo = readSingle(params, "to");
  const from = rawFrom && isControlDate(rawFrom) ? rawFrom : null;
  const to = rawTo && isControlDate(rawTo) ? rawTo : null;
  const rawReads = readSingle(params, "reads");
  const reads: ActivityReadFilter = rawReads === "include" || rawReads === "only" || rawReads === "exclude"
    ? rawReads
    : "exclude";
  const rawPeek = readSingle(params, "peek");
  const peekId = rawPeek && /^[1-9][0-9]{0,18}$/.test(rawPeek) ? rawPeek : null;

  return {
    q,
    actors,
    recordType,
    recordId,
    kinds,
    from: from && to && from > to ? null : from,
    to: from && to && from > to ? null : to,
    reads,
    peekId,
  };
}

/** Builds the URL search string for `onNavigateSearch` (`?view=activity&...`). */
export function buildActivityViewSearch(filters: ActivityFilters): string {
  const params = new URLSearchParams({ view: "activity" });
  const trimmedQ = filters.q.trim();
  if (trimmedQ) params.set("q", trimmedQ);
  if (filters.actors.length > 0) params.set("actor", [...filters.actors].sort().join(","));
  if (filters.recordType) params.set("recordType", filters.recordType);
  if (filters.recordType && filters.recordId && recordTypeSupportsRecordId(filters.recordType)) {
    params.set("recordId", filters.recordId);
  }
  if (filters.kinds.length > 0) params.set("kind", [...filters.kinds].sort().join(","));
  if (filters.from) params.set("from", filters.from);
  if (filters.to) params.set("to", filters.to);
  if (filters.reads !== "exclude") params.set("reads", filters.reads);
  if (filters.peekId) params.set("peek", filters.peekId);
  return `?${params.toString()}`;
}

/** Builds a shareable `/activity?...` href for a given filter state (used on peek links). */
export function activityHref(filters: ActivityFilters): string {
  const params = new URLSearchParams();
  const trimmedQ = filters.q.trim();
  if (trimmedQ) params.set("q", trimmedQ);
  if (filters.actors.length > 0) params.set("actor", [...filters.actors].sort().join(","));
  if (filters.recordType) params.set("recordType", filters.recordType);
  if (filters.recordType && filters.recordId && recordTypeSupportsRecordId(filters.recordType)) {
    params.set("recordId", filters.recordId);
  }
  if (filters.kinds.length > 0) params.set("kind", [...filters.kinds].sort().join(","));
  if (filters.from) params.set("from", filters.from);
  if (filters.to) params.set("to", filters.to);
  if (filters.reads !== "exclude") params.set("reads", filters.reads);
  if (filters.peekId) params.set("peek", filters.peekId);
  return workspaceHref("activity", params);
}

/** Builds the API query parameters for `/api/workspace/activity` and `/api/workspace/activity/export`. */
export function activityApiQueryParams(
  filters: Omit<ActivityFilters, "peekId">,
  before: string | null = null,
): URLSearchParams {
  const params = new URLSearchParams();
  if (before !== null) params.set("before", before);
  const trimmedQ = filters.q.trim();
  if (trimmedQ) params.set("q", trimmedQ);
  if (filters.actors.length > 0) params.set("actor", [...filters.actors].sort().join(","));
  if (filters.recordType) params.set("recordType", filters.recordType);
  if (filters.recordType && filters.recordId && recordTypeSupportsRecordId(filters.recordType)) {
    params.set("recordId", filters.recordId);
  }
  if (filters.kinds.length > 0) params.set("kind", [...filters.kinds].sort().join(","));
  if (filters.from) params.set("from", filters.from);
  if (filters.to) params.set("to", filters.to);
  if (filters.reads !== "exclude") params.set("reads", filters.reads);
  return params;
}

export function hasActiveActivityFilters(filters: Omit<ActivityFilters, "peekId">): boolean {
  return filters.q.trim() !== ""
    || filters.actors.length > 0
    || filters.recordType !== null
    || filters.recordId !== null
    || filters.kinds.length > 0
    || filters.from !== null
    || filters.to !== null
    || filters.reads !== "exclude";
}

export function countSecondaryActivityFilters(filters: Omit<ActivityFilters, "peekId">): number {
  let count = 0;
  if (filters.actors.length > 0) count += 1;
  if (filters.recordType !== null) count += 1;
  if (filters.recordId !== null) count += 1;
  if (filters.kinds.length > 0) count += 1;
  if (filters.from !== null || filters.to !== null) count += 1;
  return count;
}

export function activityFilterScopeKey(filters: Omit<ActivityFilters, "peekId">): string {
  return activityApiQueryParams(filters, null).toString();
}
