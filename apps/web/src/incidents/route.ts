import { hrefForViewSearch, viewPaths } from "../routes/paths";
import {
  INCIDENT_KINDS,
  INCIDENT_SEVERITIES,
  INCIDENT_STATES,
  type IncidentKind,
  type IncidentSeverity,
  type IncidentState,
} from "./types";

export type IncidentsListMode = "incidents" | "exercises";
export type IncidentTab = "timeline" | "breach" | "details" | "activity";

export interface IncidentsRegisterRoute {
  search: string;
  kinds: IncidentKind[];
  severities: IncidentSeverity[];
  states: IncidentState[];
  mode: IncidentsListMode;
  before: string | null;
  peekId: string | null;
  openCreate: boolean;
}

export interface IncidentDetailRoute {
  tab: IncidentTab;
  from: string | null;
}

const PEEK_PREFIX = "incident:";
const INCIDENT_TABS: readonly IncidentTab[] = ["timeline", "breach", "details", "activity"];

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
  const beforeParam = params.get("before")?.trim() || null;
  return {
    search: params.get("q") ?? "",
    kinds: parseMultiEnum(params, "kind", INCIDENT_KINDS),
    severities: parseMultiEnum(params, "severity", INCIDENT_SEVERITIES),
    states: parseMultiEnum(params, "state", INCIDENT_STATES),
    mode: modeParam === "exercises" ? "exercises" : "incidents",
    before: beforeParam,
    peekId: parsePeekId(params.get("peek")),
    openCreate: params.get("new") === "incident",
  };
}

/** Builds a workspace view search string (`?view=incidents&...`) for `onNavigateSearch`. */
export function buildIncidentsRegisterSearch(route: IncidentsRegisterRoute): string {
  const params = new URLSearchParams({ view: "incidents" });
  const trimmed = route.search.trim();
  if (trimmed) params.set("q", trimmed);
  for (const kind of route.kinds) params.append("kind", kind);
  for (const severity of route.severities) params.append("severity", severity);
  for (const state of route.states) params.append("state", state);
  if (route.mode === "exercises") params.set("mode", "exercises");
  if (route.before) params.set("before", route.before);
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
