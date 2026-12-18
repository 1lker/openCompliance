import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { translate } from "../i18n/securityOperations";
import { isControlDate } from "../controls/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch, vulnerabilityRecordHref } from "../routes/paths";
import {
  VULNERABILITY_SEVERITIES,
  VULNERABILITY_SOURCES,
  VULNERABILITY_STATUSES,
  VULNERABILITY_TIMELINESS_FILTERS,
} from "./labels";
import type {
  VulnerabilityListFilters,
  VulnerabilitySeverity,
  VulnerabilitySort,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilityTimeliness,
} from "./types";

export type VulnerabilityRecordTab = "overview" | "closure" | "history";

export const VULNERABILITY_RECORD_TABS: readonly VulnerabilityRecordTab[] = ["overview", "closure", "history"];

const display = listDisplay("need", ["severity", "source", "deadline"], true);

export interface VulnerabilityRegisterRoute extends ListDisplay {
  /** Search, filters and a chosen `sort`; never `page`, which the route keeps beside them. */
  filters: VulnerabilityListFilters;
  /** Cursor of the unsorted list, which reads newest first; a `sort` order pages by `page` alone. */
  before: string | null;
  page: number;
  peekId: string | null;
}

export const VULNERABILITY_SORT_OPTIONS: { value: VulnerabilitySort; label: string }[] = [
  { value: "newest", get label() { return translate("vulnerabilities.newest"); } },
  { value: "urgency", get label() { return translate("vulnerabilities.urgency"); } },
  { value: "severity_desc", get label() { return translate("vulnerabilities.highestSeverity"); } },
  { value: "severity_asc", get label() { return translate("vulnerabilities.lowestSeverity"); } },
  { value: "due_asc", get label() { return translate("vulnerabilities.dueFirst"); } },
  { value: "due_desc", get label() { return translate("vulnerabilities.dueLast"); } },
];

/**
 * The order a register reads when the address names none, and the one its sort menu then shows: in sections, the ones
 * that need action rank by urgency (severity, then the nearest deadline); as one list, newest first.
 */
export function defaultVulnerabilitySort(isSectioned: boolean): VulnerabilitySort {
  return isSectioned ? "urgency" : "newest";
}

function parseSort(raw: string | null): VulnerabilitySort | undefined {
  return VULNERABILITY_SORT_OPTIONS.find((option) => option.value === raw)?.value;
}

function parseSortedPage(raw: string | null): number {
  if (!raw || !/^[1-9][0-9]{0,6}$/.test(raw)) return 1;
  return Number(raw);
}

/** Sets the order and page on search params: the cursor when the address names no order, a page number in any. */
function setPaging(params: URLSearchParams, route: Pick<VulnerabilityRegisterRoute, "filters" | "before" | "page">) {
  if (route.filters.sort) {
    params.set("sort", route.filters.sort);
    if (route.page > 1) params.set("page", String(route.page));
  } else if (route.before) {
    params.set("before", route.before);
    if (route.page > 1) params.set("page", String(route.page));
  }
}

export interface VulnerabilityRecordRoute {
  tab: VulnerabilityRecordTab;
  /** The register search string (e.g. `?severity=high&status=open`) the user came from, for Breadcrumbs. */
  from: string | null;
}

const PEEK_PREFIX = "vulnerability:";

function parseOne<T extends string>(raw: string | null, allowed: readonly T[]): T | undefined {
  return raw !== null && allowed.includes(raw as T) ? (raw as T) : undefined;
}

function parsePeekId(raw: string | null): string | null {
  if (!raw || !raw.startsWith(PEEK_PREFIX)) return null;
  const id = raw.slice(PEEK_PREFIX.length);
  return isProgramRecordId(id) ? id : null;
}

function parsePage(raw: string | null, before: string | null): number {
  if (!before) return 1;
  if (!raw || !/^[1-9][0-9]*$/.test(raw)) return 2;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 2 ? parsed : 2;
}

export function parseVulnerabilityRegisterRoute(search: string): VulnerabilityRegisterRoute {
  const params = new URLSearchParams(search);
  const q = params.get("q")?.trim() || undefined;
  const status = parseOne<VulnerabilityStatus>(params.get("status"), VULNERABILITY_STATUSES);
  const severity = parseOne<VulnerabilitySeverity>(params.get("severity"), VULNERABILITY_SEVERITIES);
  const source = parseOne<VulnerabilitySource>(params.get("source"), VULNERABILITY_SOURCES);
  const timeliness = parseOne<VulnerabilityTimeliness>(params.get("timeliness"), VULNERABILITY_TIMELINESS_FILTERS);
  const rawScopeId = params.get("scopeId");
  const scopeId = rawScopeId && isProgramRecordId(rawScopeId) ? rawScopeId : undefined;
  const rawOwner = params.get("ownerMemberId")?.trim();
  const ownerMemberId = rawOwner || undefined;
  const rawFrom = params.get("foundFrom");
  const foundFrom = rawFrom && isControlDate(rawFrom) ? rawFrom : undefined;
  const rawTo = params.get("foundTo");
  const foundTo = rawTo && isControlDate(rawTo) ? rawTo : undefined;
  const sort = parseSort(params.get("sort"));
  const rawBefore = sort ? null : params.get("before");
  const before = rawBefore && isProgramRecordId(rawBefore) ? rawBefore : null;
  const page = sort ? parseSortedPage(params.get("page")) : parsePage(params.get("page"), before);
  const peekId = parsePeekId(params.get("peek"));

  return {
    ...display.read(params),
    filters: {
      ...(q ? { q } : {}),
      ...(status ? { status } : {}),
      ...(severity ? { severity } : {}),
      ...(source ? { source } : {}),
      ...(timeliness ? { timeliness } : {}),
      ...(scopeId ? { scopeId } : {}),
      ...(ownerMemberId ? { ownerMemberId } : {}),
      ...(foundFrom ? { foundFrom } : {}),
      ...(foundTo ? { foundTo } : {}),
      ...(sort ? { sort } : {}),
    },
    before,
    page,
    peekId,
  };
}

export function buildVulnerabilityRegisterSearch(route: VulnerabilityRegisterRoute): string {
  const params = new URLSearchParams({ view: "vulnerabilities" });
  const { filters, before, page, peekId } = route;
  if (filters.q?.trim()) params.set("q", filters.q.trim());
  if (filters.status) params.set("status", filters.status);
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.source) params.set("source", filters.source);
  if (filters.timeliness) params.set("timeliness", filters.timeliness);
  if (filters.scopeId) params.set("scopeId", filters.scopeId);
  if (filters.ownerMemberId) params.set("ownerMemberId", filters.ownerMemberId);
  if (filters.foundFrom) params.set("foundFrom", filters.foundFrom);
  if (filters.foundTo) params.set("foundTo", filters.foundTo);
  display.write(params, route);
  setPaging(params, { filters, before, page });
  if (peekId) params.set("peek", `${PEEK_PREFIX}${peekId}`);
  return `?${params}`;
}

export function vulnerabilityRegisterHref(route: VulnerabilityRegisterRoute): string {
  return hrefForViewSearch(buildVulnerabilityRegisterSearch(route));
}

/** Search params for the register without `view=` or `peek=`, used in `from=` on record page links. */
export function serializeRegisterFrom(route: VulnerabilityRegisterRoute): string | null {
  const params = new URLSearchParams();
  const { filters, before, page } = route;
  if (filters.q?.trim()) params.set("q", filters.q.trim());
  if (filters.status) params.set("status", filters.status);
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.source) params.set("source", filters.source);
  if (filters.timeliness) params.set("timeliness", filters.timeliness);
  if (filters.scopeId) params.set("scopeId", filters.scopeId);
  if (filters.ownerMemberId) params.set("ownerMemberId", filters.ownerMemberId);
  if (filters.foundFrom) params.set("foundFrom", filters.foundFrom);
  if (filters.foundTo) params.set("foundTo", filters.foundTo);
  display.write(params, route);
  setPaging(params, { filters, before, page });
  const query = params.toString();
  return query ? `?${query}` : null;
}

export function vulnerabilityFullRecordHref(
  id: string,
  options?: { tab?: VulnerabilityRecordTab; from?: string | null },
): string {
  const params = new URLSearchParams();
  if (options?.tab && options.tab !== "overview") params.set("tab", options.tab);
  if (options?.from) params.set("from", options.from);
  return vulnerabilityRecordHref(id, params);
}

export function parseVulnerabilityRecordRoute(search: string): VulnerabilityRecordRoute {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const tab = VULNERABILITY_RECORD_TABS.includes(rawTab as VulnerabilityRecordTab)
    ? (rawTab as VulnerabilityRecordTab)
    : "overview";
  const rawFrom = params.get("from");
  // Keep only safe relative query strings (`?a=b`), never an arbitrary URL or path.
  const from = rawFrom && rawFrom.startsWith("?") && !rawFrom.includes("://") ? rawFrom : null;
  return { tab, from };
}

export function buildVulnerabilityRecordSearch(id: string, route: VulnerabilityRecordRoute): string {
  const params = new URLSearchParams({ view: "vulnerabilities", vulnerability: id });
  if (route.tab !== "overview") params.set("tab", route.tab);
  if (route.from) params.set("from", route.from);
  return `?${params}`;
}

export function hasActiveVulnerabilityFilters(filters: VulnerabilityListFilters): boolean {
  return Boolean(
    filters.q
    || filters.status
    || filters.severity
    || filters.source
    || filters.timeliness
    || filters.scopeId
    || filters.ownerMemberId
    || filters.foundFrom
    || filters.foundTo,
  );
}
