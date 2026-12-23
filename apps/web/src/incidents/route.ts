import { listDisplay, type ListDisplay } from "../ui/listDisplay";
import { translate } from "../i18n/incidents-actions-registers";
import { hrefForViewSearch, viewPaths } from "../routes/paths";
import { isValidId } from "../shared/decoders";
import {
  INCIDENT_KINDS,
  INCIDENT_SEVERITIES,
  INCIDENT_STATES,
  type IncidentKind,
  type IncidentSeverity,
  type IncidentSort,
  type IncidentState,
} from "./types";

export type IncidentsListMode = "incidents" | "exercises" | "follow-ups";
/** Which follow-up items the Follow-ups list shows; it rests on the open ones. */
export type FollowUpStatusFilter = "open" | "completed" | "all";
export type IncidentTab = "timeline" | "exercise" | "breach" | "reporting" | "details" | "activity";

const display = listDisplay("severity", ["reference", "severity", "owner", "type", "end"]);

export interface IncidentsRegisterRoute extends ListDisplay {
  search: string;
  kinds: IncidentKind[];
  severities: IncidentSeverity[];
  states: IncidentState[];
  mode: IncidentsListMode;
  sort: IncidentSort;
  /** Cursor of the newest order; every other order pages by `page` alone. */
  before: string | null;
  /** Page number (from 1) of every order but newest. */
  page: number;
  peekId: string | null;
  openCreate: boolean;
  /** Follow-ups list only: the status shown and the owner it is narrowed to. */
  followUpStatus: FollowUpStatusFilter;
  followUpOwner: string | null;
}

export interface IncidentDetailRoute {
  tab: IncidentTab;
  from: string | null;
}

const PEEK_PREFIX = "incident:";

export const INCIDENT_SORT_OPTIONS: { value: IncidentSort; label: string }[] = [
  { value: "newest", get label() { return translate("newestFirst"); } },
  { value: "severity_desc", get label() { return translate("highestSeverity"); } },
  { value: "severity_asc", get label() { return translate("lowestSeverity"); } },
  { value: "deadline_asc", get label() { return translate("deadlineFirst"); } },
];

function parseSort(raw: string | null): IncidentSort {
  return INCIDENT_SORT_OPTIONS.find((option) => option.value === raw)?.value ?? "newest";
}

function parsePage(raw: string | null): number {
  if (!raw || !/^[1-9][0-9]{0,6}$/.test(raw)) return 1;
  return Number(raw);
}
const INCIDENT_TABS: readonly IncidentTab[] = ["timeline", "exercise", "breach", "reporting", "details", "activity"];

function parseMultiEnum<const T extends readonly string[]>(params: URLSearchParams, key: string, allowed: T): T[number][] {
  const seen = new Set<string>();
  const result: T[number][] = [];
  for (const raw of params.getAll(key)) {
    for (const part of raw.split(",")) {
      const value = part.trim();
      if ((allowed as readonly string[]).includes(value) && !seen.has(value)) {
        seen.add(value);
        result.push(value as T[number]);
      }
    }
  }
  return result;
}

function parsePeekId(raw: string | null): string | null {
  if (!raw || !raw.startsWith(PEEK_PREFIX)) return null;
  const id = raw.slice(PEEK_PREFIX.length).trim();
  return id.length > 0 && !id.includes("/") ? id : null;
}

/** Parses `/incidents` filter, paging, and peek state from the workspace view search string. */
export function parseIncidentsRegisterRoute(search: string): IncidentsRegisterRoute {
  const params = new URLSearchParams(search);
  const modeParam = params.get("mode");
  const beforeRaw = params.get("before")?.trim() || null;
  if (modeParam === "follow-ups") {
    const statusParam = params.get("followUp");
    const owner = params.get("owner")?.trim() ?? "";
    return {
      search: "",
      kinds: [],
      severities: [],
      states: [],
      mode: "follow-ups",
      sort: "newest",
      before: beforeRaw,
      page: 1,
      peekId: null,
      openCreate: false,
      followUpStatus: statusParam === "completed" || statusParam === "all" ? statusParam : "open",
      followUpOwner: isValidId(owner) ? owner : null,
    };
  }
  const sort = parseSort(params.get("sort"));
  const beforeParam = sort === "newest" ? beforeRaw : null;
  return {
    search: params.get("q") ?? "",
    kinds: parseMultiEnum(params, "kind", INCIDENT_KINDS),
    severities: parseMultiEnum(params, "severity", INCIDENT_SEVERITIES),
    states: parseMultiEnum(params, "state", INCIDENT_STATES),
    mode: modeParam === "exercises" ? "exercises" : "incidents",
    ...display.read(params),
    sort,
    before: beforeParam,
    page: sort === "newest" ? 1 : parsePage(params.get("page")),
    peekId: parsePeekId(params.get("peek")),
    openCreate: params.get("new") === "incident",
    followUpStatus: "open",
    followUpOwner: null,
  };
}

/** Builds a workspace view search string (`?view=incidents&...`) for `onNavigateSearch`. */
export function buildIncidentsRegisterSearch(route: IncidentsRegisterRoute): string {
  const params = new URLSearchParams({ view: "incidents" });
  if (route.mode === "follow-ups") {
    params.set("mode", "follow-ups");
    if (route.followUpStatus !== "open") params.set("followUp", route.followUpStatus);
    if (route.followUpOwner) params.set("owner", route.followUpOwner);
    if (route.before) params.set("before", route.before);
    return `?${params}`;
  }
  const trimmed = route.search.trim();
  if (trimmed) params.set("q", trimmed);
  for (const kind of route.kinds) params.append("kind", kind);
  for (const severity of route.severities) params.append("severity", severity);
  for (const state of route.states) params.append("state", state);
  if (route.mode === "exercises") params.set("mode", "exercises");
  display.write(params, route);
  if (route.sort !== "newest") {
    params.set("sort", route.sort);
    if (route.page > 1) params.set("page", String(route.page));
  } else if (route.before) {
    params.set("before", route.before);
  }
  if (route.peekId) params.set("peek", `${PEEK_PREFIX}${route.peekId}`);
  if (route.openCreate) params.set("new", "incident");
  return `?${params}`;
}

/** URL path + query string for the incidents register. */
export function incidentsRegisterHref(route: IncidentsRegisterRoute): string {
  return hrefForViewSearch(buildIncidentsRegisterSearch(route));
}

/** URL that opens a specific incident in the side peek over the current register state. */
export function incidentPeekHref(route: IncidentsRegisterRoute, id: string): string {
  return incidentsRegisterHref({ ...route, peekId: id, openCreate: false });
}

/** The query portion of the current register filters (without `peek` or `new`) to preserve in breadcrumbs. */
export function registerReturnQuery(route: IncidentsRegisterRoute): string | null {
  const href = incidentsRegisterHref({ ...route, peekId: null, openCreate: false });
  const index = href.indexOf("?");
  return index >= 0 ? href.slice(index + 1) : null;
}

/** URL for the full incident record page (`/incidents/$incidentId`). */
export function incidentDetailHref(
  incidentId: string,
  options?: { tab?: IncidentTab; from?: string | null },
): string {
  const params = new URLSearchParams();
  if (options?.tab && options.tab !== "timeline") params.set("tab", options.tab);
  if (options?.from) params.set("from", options.from);
  const query = params.toString();
  const base = `${viewPaths.incidents}/${encodeURIComponent(incidentId)}`;
  return query ? `${base}?${query}` : base;
}

/** Parses `tab` and optional `from` filter return params on `/incidents/$incidentId`. */
export function parseIncidentDetailRoute(search: string): IncidentDetailRoute {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const tab = rawTab && (INCIDENT_TABS as readonly string[]).includes(rawTab)
    ? (rawTab as IncidentTab)
    : "timeline";
  const from = params.get("from")?.trim() || null;
  return { tab, from };
}

/** Builds view search string for `/incidents/$incidentId` tab transitions via `onNavigateSearch`. */
export function buildIncidentDetailSearch(incidentId: string, tab: IncidentTab, from: string | null): string {
  const params = new URLSearchParams({ view: "incidents", incident: incidentId });
  if (tab !== "timeline") params.set("tab", tab);
  if (from) params.set("from", from);
  return `?${params}`;
}

/** Breadcrumb link back to `/incidents`, preserving any filter query params the user came from. */
export function incidentsBreadcrumbHref(from: string | null): string {
  if (!from) return viewPaths.incidents;
  const parsed = parseIncidentsRegisterRoute(`?${from}`);
  return incidentsRegisterHref({ ...parsed, peekId: null, openCreate: false });
}

/** True when any search or facet filter is narrowing the register. */
export function hasActiveIncidentFilters(route: IncidentsRegisterRoute): boolean {
  return route.search.trim().length > 0
    || route.kinds.length > 0
    || route.severities.length > 0
    || route.states.length > 0;
}

/** The Follow-ups list at its rest: open items of every owner, newest first. */
export function followUpsListRoute(route: IncidentsRegisterRoute): IncidentsRegisterRoute {
  return {
    ...route,
    mode: "follow-ups",
    before: null,
    page: 1,
    peekId: null,
    openCreate: false,
    followUpStatus: "open",
    followUpOwner: null,
  };
}
