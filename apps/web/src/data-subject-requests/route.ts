import { isProgramRecordId } from "../program-scope/transport";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import type {
  DsrDetailTab,
  DsrListFilters,
  DsrOutcome,
  DsrQueueState,
  DsrRightType,
  DsrRoute,
  DsrVerificationStatus,
} from "./types";

const QUEUE_STATES: readonly DsrQueueState[] = [
  "on_track",
  "due_soon",
  "overdue",
  "closed_on_time",
  "closed_late",
];

const RIGHT_TYPES: readonly DsrRightType[] = [
  "access",
  "rectification",
  "erasure",
  "restriction",
  "portability",
  "objection",
  "automated_decision_review",
];

const VERIFICATION_STATUSES: readonly DsrVerificationStatus[] = [
  "not_needed",
  "pending",
  "requested",
  "verified",
  "unable_to_verify",
];

const OUTCOMES: readonly DsrOutcome[] = [
  "fulfilled",
  "partially_fulfilled",
  "refused",
  "withdrawn",
];

const DETAIL_TABS: readonly DsrDetailTab[] = ["overview", "workflow", "audit"];

function pickOne<T extends string>(value: string | null, allowed: readonly T[]): T | "" {
  return value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : "";
}

function parseRecordParam(value: string | null): string | null {
  if (!value) return null;
  const trimmed = value.startsWith("dsr:") ? value.slice(4) : value;
  return isProgramRecordId(trimmed) ? trimmed : null;
}

export const EMPTY_DSR_FILTERS: DsrListFilters = {
  search: "",
  queueState: "",
  requestType: "",
  verificationStatus: "",
  outcome: "",
};

/** Parses `/data-subject-requests` search parameters into typed register, peek, and record state. */
export function parseDsrRoute(search: string): DsrRoute {
  const params = new URLSearchParams(search);
  const before = params.get("before");
  const tab = params.get("tab");
  const requestRaw = params.get("request");
  const peekRaw = params.get("peek");

  return {
    search: params.get("q") ?? "",
    queueState: pickOne(params.get("queueState"), QUEUE_STATES),
    requestType: pickOne(params.get("requestType"), RIGHT_TYPES),
    verificationStatus: pickOne(params.get("verificationStatus"), VERIFICATION_STATUSES),
    outcome: pickOne(params.get("outcome"), OUTCOMES),
    before: before && isProgramRecordId(before) ? before : null,
    // Keep non-numeric malformed IDs visible to the detail screen so it shows "Request not found".
    requestId: requestRaw !== null && requestRaw.trim() !== "" ? requestRaw.trim() : null,
    peekId: parseRecordParam(peekRaw),
    tab: DETAIL_TABS.includes(tab as DsrDetailTab) ? (tab as DsrDetailTab) : "overview",
    openNew: params.has("new"),
  };
}

/** Builds the `?view=data-subject-requests...` search string expected by `onNavigateSearch`. */
export function buildDsrSearch(route: Partial<DsrRoute>): string {
  const params = new URLSearchParams({ view: "data-subject-requests" });
  if (route.search) params.set("q", route.search);
  if (route.queueState) params.set("queueState", route.queueState);
  if (route.requestType) params.set("requestType", route.requestType);
  if (route.verificationStatus) params.set("verificationStatus", route.verificationStatus);
  if (route.outcome) params.set("outcome", route.outcome);
  if (route.before) params.set("before", route.before);
  if (route.requestId) {
    params.set("request", route.requestId);
    if (route.tab && route.tab !== "overview") params.set("tab", route.tab);
  } else if (route.peekId) {
    params.set("peek", `dsr:${route.peekId}`);
  }
  if (route.openNew) params.set("new", "1");
  return `?${params}`;
}

/** Builds a linkable `/data-subject-requests...` path URL for `<a href>` / Astryx `Link`. */
export function dsrHref(route: Partial<DsrRoute>): string {
  return hrefForViewSearch(buildDsrSearch(route));
}

/** Direct URL for the register list preserving filters (and optional cursor). */
export function dsrListHref(filters: DsrListFilters = EMPTY_DSR_FILTERS, before: string | null = null): string {
  return dsrHref({ ...filters, before, peekId: null, requestId: null });
}

/** Direct URL opening a record in the peek panel over the current register filters. */
export function dsrPeekHref(id: string, route: Partial<DsrRoute> = {}): string {
  return dsrHref({ ...route, peekId: id, requestId: null, tab: "overview" });
}

/** Direct URL opening the full record page while retaining register filters for breadcrumb return. */
export function dsrDetailHref(id: string, route: Partial<DsrRoute> = {}, tab: DsrDetailTab = "overview"): string {
  return dsrHref({ ...route, requestId: id, peekId: null, tab });
}

/** Plain `/data-subject-requests` base path with optional params. */
export function dsrBaseHref(params?: Record<string, string>): string {
  return workspaceHref("data-subject-requests", params);
}

/** Builds the query string sent to `GET /api/data-subject-requests`. */
export function dsrApiQuery(filters: DsrListFilters, before: string | null): URLSearchParams {
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  if (filters.queueState) params.set("queueState", filters.queueState);
  if (filters.requestType) params.set("requestType", filters.requestType);
  if (filters.verificationStatus) params.set("verificationStatus", filters.verificationStatus);
  if (filters.outcome) params.set("outcome", filters.outcome);
  if (filters.search.trim()) params.set("search", filters.search.trim());
  return params;
}

export function hasActiveDsrFilters(filters: DsrListFilters): boolean {
  return Boolean(
    filters.search.trim()
    || filters.queueState
    || filters.requestType
    || filters.verificationStatus
    || filters.outcome,
  );
}
