import { translate } from "../i18n/incidents-actions-registers";
import { isControlDate } from "../controls/transport";
import { SYSTEM_RETENTION_ACTOR } from "../evidence-retention/types";
import { isProgramRecordId } from "../program-scope/transport";
import { workspaceHref } from "../routes/paths";
import { isValidId } from "../shared/decoders";
import { CUSTOM_RULE_ID_MAX, TITLE_MAX } from "../shared/limits";
import { TRUST_CENTER_ACTOR } from "../trust-center/privacyActor";

export type ActivityReadFilter = "exclude" | "include" | "only";

export const ACTIVITY_RECORD_TYPES = [
  {
    value: "control",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "policy",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "document",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "check",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "engagement",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "finding",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "statement",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "scope_entry",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "risk",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "incident",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "vulnerability",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "vendor",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "dsr",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "internal_audit",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "management_review",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "nonconformity",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "change",
    supportsApiRecordId: false,
    supportsRecordPicker: false,
  },
  {
    value: "processing",
    supportsApiRecordId: false,
    supportsRecordPicker: false,
  },
  {
    value: "trust_center",
    supportsApiRecordId: true,
    supportsRecordPicker: false,
  },
  {
    value: "api_token",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "custom_rule",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "member",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "connector",
    supportsApiRecordId: false,
    supportsRecordPicker: false,
  },
  {
    value: "test",
    supportsApiRecordId: true,
    supportsRecordPicker: true,
  },
  {
    value: "restore_drill",
    supportsApiRecordId: true,
    supportsRecordPicker: false,
  },
] as const;

export type ActivityRecordType = (typeof ACTIVITY_RECORD_TYPES)[number]["value"];

const recordTypeMap = new Map<string, (typeof ACTIVITY_RECORD_TYPES)[number]>(
  ACTIVITY_RECORD_TYPES.map((entry) => [entry.value, entry]),
);

export function isActivityRecordType(value: string): value is ActivityRecordType {
  return recordTypeMap.has(value);
}

export function activityRecordTypeLabel(value: ActivityRecordType): string {
  return translate(`activityRecords.${value}.label`);
}

export function activityRecordTypeSingular(value: ActivityRecordType): string {
  return translate(`activityRecords.${value}.singular`);
}

export function activityRecordTypePlural(value: ActivityRecordType): string {
  return translate(`activityRecords.${value}.plural`);
}

export function recordTypeSupportsApiRecordId(value: ActivityRecordType | null): boolean {
  return value !== null && (recordTypeMap.get(value)?.supportsApiRecordId ?? false);
}

export function recordTypeSupportsRecordPicker(value: ActivityRecordType | null): boolean {
  return value !== null && (recordTypeMap.get(value)?.supportsRecordPicker ?? false);
}

function isValidCustomRuleId(raw: string): boolean {
  return raw.length > 0 && raw.length <= CUSTOM_RULE_ID_MAX && /^[a-z0-9]+([.-][a-z0-9]+)*$/.test(raw);
}

function isValidTargetId(raw: string): boolean {
  return raw.length > 0
    && raw.length <= 256
    && raw !== "."
    && raw !== ".."
    && /^[a-zA-Z0-9_.-]+$/.test(raw);
}

/** UTC calendar date accepted by the activity API (`0001-01-01`..=`9998-12-31`, matching Rust `parse_utc_day`). */
export function isActivityUtcDate(raw: string): boolean {
  return isControlDate(raw) && !raw.startsWith("9999");
}

export function isValidActivityRecordId(recordType: ActivityRecordType, raw: string): boolean {
  switch (recordType) {
    case "control":
    case "policy":
    case "document":
    case "statement":
    case "scope_entry":
    case "risk":
    case "incident":
    case "vulnerability":
    case "vendor":
    case "dsr":
    case "internal_audit":
    case "management_review":
    case "nonconformity":
    case "api_token":
    case "restore_drill":
      return isProgramRecordId(raw);
    case "custom_rule":
      return isValidCustomRuleId(raw);
    case "member":
      return isValidId(raw);
    case "check":
    case "engagement":
    case "finding":
    case "trust_center":
    case "test":
      return isValidTargetId(raw);
    case "change":
    case "processing":
    case "connector":
      return false;
  }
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
  before: string | null;
};

/**
 * What the list reads. `leaveOutKinds` is for a list that should not show routine events (Home leaves out sign-ins);
 * no URL carries it, so the Activity log, which is read from its URL, always lists every kind.
 */
export type ActivityQueryFilters = Omit<ActivityFilters, "peekId" | "before"> & { leaveOutKinds?: readonly string[] };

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
  before: null,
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

export function isActivityMemberId(value: unknown): value is string {
  return (typeof value === "string" && /^service:[1-9][0-9]{0,18}$/.test(value))
    || value === SYSTEM_RETENTION_ACTOR || value === TRUST_CENTER_ACTOR || isValidId(value);
}

export function parseActivitySearch(search: string, knownKinds: ReadonlySet<string>): ActivityFilters {
  const params = new URLSearchParams(search);
  const q = (params.get("q") ?? "").replace(/\0/g, "").slice(0, TITLE_MAX);
  const actors = readCsvList(params, "actor").filter(isActivityMemberId);
  const rawType = readSingle(params, "recordType");
  const recordType = rawType && isActivityRecordType(rawType) ? rawType : null;
  const rawRecordId = readSingle(params, "recordId");
  const recordId = recordType && rawRecordId && isValidActivityRecordId(recordType, rawRecordId)
    ? rawRecordId
    : null;
  const kinds = readCsvList(params, "kind").filter((kind) => knownKinds.has(kind));
  const rawFrom = readSingle(params, "from");
  const rawTo = readSingle(params, "to");
  const from = rawFrom && isActivityUtcDate(rawFrom) ? rawFrom : null;
  const to = rawTo && isActivityUtcDate(rawTo) ? rawTo : null;
  const rawReads = readSingle(params, "reads");
  const reads: ActivityReadFilter = rawReads === "include" || rawReads === "only" || rawReads === "exclude"
    ? rawReads
    : "exclude";
  const rawPeek = readSingle(params, "peek");
  const peekId = rawPeek && isProgramRecordId(rawPeek) ? rawPeek : null;
  const rawBefore = readSingle(params, "before");
  const before = rawBefore && isProgramRecordId(rawBefore) ? rawBefore : null;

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
    before,
  };
}

function writeQueryParams(params: URLSearchParams, filters: ActivityQueryFilters): void {
  const trimmedQ = filters.q.replace(/\0/g, "").trim().slice(0, TITLE_MAX);
  if (trimmedQ) params.set("q", trimmedQ);
  if (filters.actors.length > 0) params.set("actor", [...filters.actors].sort().join(","));
  if (filters.recordType) params.set("recordType", filters.recordType);
  if (
    filters.recordType
    && filters.recordId
    && recordTypeSupportsApiRecordId(filters.recordType)
    && isValidActivityRecordId(filters.recordType, filters.recordId)
  ) {
    params.set("recordId", filters.recordId);
  }
  if (filters.kinds.length > 0) params.set("kind", [...filters.kinds].sort().join(","));
  if (filters.leaveOutKinds !== undefined && filters.leaveOutKinds.length > 0) {
    params.set("excludeKind", [...filters.leaveOutKinds].sort().join(","));
  }
  if (filters.from && isActivityUtcDate(filters.from)) params.set("from", filters.from);
  if (filters.to && isActivityUtcDate(filters.to)) params.set("to", filters.to);
  if (filters.reads !== "exclude") params.set("reads", filters.reads);
}

/** Builds the URL search string for `onNavigateSearch` (`?view=activity&...`). */
export function buildActivityViewSearch(filters: ActivityFilters): string {
  const params = new URLSearchParams({ view: "activity" });
  writeQueryParams(params, filters);
  if (filters.peekId && isProgramRecordId(filters.peekId)) params.set("peek", filters.peekId);
  if (filters.before && isProgramRecordId(filters.before)) params.set("before", filters.before);
  return `?${params.toString()}`;
}

/** Builds a shareable `/activity?...` href for a given filter state (used on peek links). */
export function activityHref(filters: ActivityFilters): string {
  const params = new URLSearchParams();
  writeQueryParams(params, filters);
  if (filters.peekId && isProgramRecordId(filters.peekId)) params.set("peek", filters.peekId);
  if (filters.before && isProgramRecordId(filters.before)) params.set("before", filters.before);
  return workspaceHref("activity", params);
}

/** Builds the API query parameters for `/api/workspace/activity` and `/api/workspace/activity/export`. */
export function activityApiQueryParams(
  filters: ActivityQueryFilters,
  before: string | null = null,
): URLSearchParams {
  const params = new URLSearchParams();
  if (before !== null && isProgramRecordId(before)) params.set("before", before);
  writeQueryParams(params, filters);
  return params;
}

export function hasActiveActivityFilters(filters: ActivityQueryFilters): boolean {
  return filters.q.trim() !== ""
    || filters.actors.length > 0
    || filters.recordType !== null
    || filters.recordId !== null
    || filters.kinds.length > 0
    || filters.from !== null
    || filters.to !== null
    || filters.reads !== "exclude";
}

export function countSecondaryActivityFilters(filters: ActivityQueryFilters): number {
  let count = 0;
  if (filters.actors.length > 0) count += 1;
  if (filters.recordType !== null) count += 1;
  if (filters.recordId !== null) count += 1;
  if (filters.kinds.length > 0) count += 1;
  if (filters.from !== null || filters.to !== null) count += 1;
  return count;
}

export function activityFilterScopeKey(filters: ActivityQueryFilters): string {
  return activityApiQueryParams(filters, null).toString();
}
