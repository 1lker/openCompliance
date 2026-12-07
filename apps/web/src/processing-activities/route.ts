import { hrefForViewSearch, processingActivityRecordHref, workspaceHref } from "../routes/paths";
import {
  DPIA_STATUSES,
  PROCESSING_ACTIVITY_STATUS_FILTERS,
  PROCESSING_ROLES,
  REVIEW_STATES,
  type DpiaStatus,
  type ProcessingActivitiesListFilters,
  type ProcessingActivityStatusFilter,
  type ProcessingRole,
  type ReviewState,
} from "./types";

export const PROCESSING_ACTIVITY_PEEK_PREFIX = "processing-activity:";

export const PROCESSING_ACTIVITY_RECORD_TABS = ["details", "dpia", "revisions", "activity"] as const;
export type ProcessingActivityRecordTab = (typeof PROCESSING_ACTIVITY_RECORD_TABS)[number];

export interface ProcessingActivitiesRoute {
  q: string;
  role: ProcessingRole | undefined;
  status: ProcessingActivityStatusFilter;
  reviewState: ReviewState | undefined;
  dpiaStatus: DpiaStatus | undefined;
  missingLegalBasis: boolean;
  missingRetention: boolean;
  before: string | null;
  page: number;
  peekId: string | null;
  createOpen: boolean;
}

function parseEnum<T extends string>(value: string | null, allowed: readonly T[]): T | undefined {
  return value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : undefined;
}

function parsePositiveInt(value: string | null): number {
  if (!value || !/^[1-9][0-9]*$/.test(value)) return 1;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : 1;
}

export function parseProcessingActivitiesRoute(search: string): ProcessingActivitiesRoute {
  const params = new URLSearchParams(search);
  const peek = params.get("peek");
  const peekId = peek && peek.startsWith(PROCESSING_ACTIVITY_PEEK_PREFIX)
    ? peek.slice(PROCESSING_ACTIVITY_PEEK_PREFIX.length).trim() || null
    : null;
  const before = params.get("before")?.trim() || null;
  return {
    q: params.get("q") ?? "",
    role: parseEnum(params.get("role"), PROCESSING_ROLES),
    status: parseEnum(params.get("status"), PROCESSING_ACTIVITY_STATUS_FILTERS) ?? "active",
    reviewState: parseEnum(params.get("reviewState"), REVIEW_STATES),
    dpiaStatus: parseEnum(params.get("dpiaStatus"), DPIA_STATUSES),
    missingLegalBasis: params.get("missingLegalBasis") === "true",
    missingRetention: params.get("missingRetention") === "true",
    before,
    page: before ? Math.max(2, parsePositiveInt(params.get("page"))) : 1,
    peekId,
    createOpen: params.get("new") === "processing-activity",
  };
}

export function filtersFromRoute(route: ProcessingActivitiesRoute): ProcessingActivitiesListFilters {
  const trimmedQ = route.q.trim();
  return {
    ...(trimmedQ ? { q: trimmedQ } : {}),
    ...(route.role ? { role: route.role } : {}),
    status: route.status,
    ...(route.reviewState ? { reviewState: route.reviewState } : {}),
    ...(route.dpiaStatus ? { dpiaStatus: route.dpiaStatus } : {}),
    ...(route.missingLegalBasis ? { missingLegalBasis: true } : {}),
    ...(route.missingRetention ? { missingRetention: true } : {}),
  };
}

export function hasActiveFilters(route: ProcessingActivitiesRoute): boolean {
  return (
    route.q.trim().length > 0
    || route.role !== undefined
    || route.status !== "active"
    || route.reviewState !== undefined
    || route.dpiaStatus !== undefined
    || route.missingLegalBasis
    || route.missingRetention
  );
}

/** Builds a `?view=processing-activities&...` search string suitable for `onNavigateSearch` and `hrefForViewSearch`. */
export function buildProcessingActivitiesSearch(route: Partial<ProcessingActivitiesRoute>): string {
  const params = new URLSearchParams({ view: "processing-activities" });
  if (route.q?.trim()) params.set("q", route.q.trim());
  if (route.role) params.set("role", route.role);
  if (route.status && route.status !== "active") params.set("status", route.status);
  if (route.reviewState) params.set("reviewState", route.reviewState);
  if (route.dpiaStatus) params.set("dpiaStatus", route.dpiaStatus);
  if (route.missingLegalBasis) params.set("missingLegalBasis", "true");
  if (route.missingRetention) params.set("missingRetention", "true");
  if (route.before) {
    params.set("before", route.before);
    if (route.page && route.page > 1) params.set("page", String(route.page));
  }
  if (route.peekId) params.set("peek", `${PROCESSING_ACTIVITY_PEEK_PREFIX}${route.peekId}`);
  return `?${params}`;
}

export function processingActivitiesHref(route: Partial<ProcessingActivitiesRoute> = {}): string {
  return hrefForViewSearch(buildProcessingActivitiesSearch(route));
}

/** Serializes the register's filter/page params (excluding `view`, `peek`, and `new`) for record breadcrumbs. */
export function serializeRegisterReturnQuery(route: ProcessingActivitiesRoute): string {
  const params = new URLSearchParams();
  if (route.q.trim()) params.set("q", route.q.trim());
  if (route.role) params.set("role", route.role);
  if (route.status !== "active") params.set("status", route.status);
  if (route.reviewState) params.set("reviewState", route.reviewState);
  if (route.dpiaStatus) params.set("dpiaStatus", route.dpiaStatus);
  if (route.missingLegalBasis) params.set("missingLegalBasis", "true");
  if (route.missingRetention) params.set("missingRetention", "true");
  if (route.before) {
    params.set("before", route.before);
    if (route.page > 1) params.set("page", String(route.page));
  }
  return params.toString();
}

export function buildRecordHref(
  activityId: string,
  options?: { tab?: ProcessingActivityRecordTab; from?: string },
): string {
  const params = new URLSearchParams();
  if (options?.tab && options.tab !== "details") params.set("tab", options.tab);
  if (options?.from) params.set("from", options.from);
  return processingActivityRecordHref(activityId, params);
}

export function parseRecordTab(search: string): ProcessingActivityRecordTab {
  const tab = new URLSearchParams(search).get("tab");
  return parseEnum(tab, PROCESSING_ACTIVITY_RECORD_TABS) ?? "details";
}

/** Rebuilds the register breadcrumb href from a record page's `from` query string, keeping only valid register params. */
export function registerBreadcrumbHref(search: string): string {
  const from = new URLSearchParams(search).get("from");
  if (!from) return workspaceHref("processing-activities");
  const parsed = parseProcessingActivitiesRoute(from.startsWith("?") ? from : `?${from}`);
  return processingActivitiesHref({ ...parsed, peekId: null, createOpen: false });
}
