import type { WorkspaceView } from "../workspace-session/types";

/** The home path shows the overview (an operator's Home); a role that cannot see it is sent on to its start screen. */
export const homePath = "/";

/** URL path of every workspace view. */
export const viewPaths = {
  overview: "/overview",
  evidence: "/evidence",
  engagements: "/audit-engagements",
  findings: "/external-findings",
  controls: "/controls",
  "program-scope": "/program-scope",
  "risk-register": "/risk-register",
  "applicability-statements": "/applicability-statements",
  policies: "/policies",
  "assigned-policies": "/assigned-policies",
  members: "/members",
  // Not "/api-tokens": the dev server, and any proxy that routes by prefix, sends a path that starts with "/api" to the API.
  "api-tokens": "/tokens",
  activity: "/activity",
  github: "/github",
  "my-work": "/my-work",
  vendors: "/vendors",
  frameworks: "/frameworks",
  "google-workspace": "/google-workspace",
  "google-cloud": "/google-cloud",
  slack: "/slack",
  "email-domains": "/email-domains",
  azure: "/azure",
  aws: "/aws",
  entra: "/entra",
  okta: "/okta",
  rippling: "/rippling",
  "setup-check": "/setup-check",
  migrations: "/migrations",
  connectors: "/connectors",
  notifications: "/notifications",
  tests: "/tests",
  "connector-coverage": "/connector-coverage",
  "processing-activities": "/processing-activities",
} as const satisfies Record<WorkspaceView, `/${string}`>;

const viewSearchKey = "view";

const viewByPath = new Map<string, WorkspaceView>(
  (Object.entries(viewPaths) as [WorkspaceView, string][]).map(([view, path]) => [path, view]),
);

function isWorkspaceView(value: string | null): value is WorkspaceView {
  return value !== null && Object.hasOwn(viewPaths, value);
}

function trimTrailingSlash(pathname: string) {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

const processingActivitiesPrefix = `${viewPaths["processing-activities"]}/`;

/** True when `pathname` is a processing activity record route (`/processing-activities/<id>` or `$activityId`). */
export function isProcessingActivityRecordPath(pathname: string): boolean {
  const path = trimTrailingSlash(pathname);
  return path.startsWith(processingActivitiesPrefix) && path.length > processingActivitiesPrefix.length;
}

/** Link to a single processing activity record page with optional search parameters. */
export function processingActivityRecordHref(
  activityId: string,
  params?: Record<string, string> | URLSearchParams,
): string {
  return withQuery(`${viewPaths["processing-activities"]}/${encodeURIComponent(activityId)}`, new URLSearchParams(params));
}

/** The view a path shows, or undefined when the path is not a workspace route. */
export function viewForPath(pathname: string): WorkspaceView | undefined {
  const path = trimTrailingSlash(pathname);
  if (path === homePath) return "overview";
  if (isProcessingActivityRecordPath(path)) return "processing-activities";
  return viewByPath.get(path);
}

function withQuery(path: string, params: URLSearchParams) {
  const query = params.toString();
  return query ? `${path}?${query}` : path;
}

/** Link to a workspace view with the search parameters that view reads. */
export function workspaceHref(view: WorkspaceView, params?: Record<string, string> | URLSearchParams): string {
  return withQuery(viewPaths[view], new URLSearchParams(params));
}

/**
 * Path URL for a view search string (`?view=controls&control=…` → `/controls?control=…`).
 * A search without a view parameter stays on the home path.
 */
export function hrefForViewSearch(search: string): string {
  const params = new URLSearchParams(search);
  if (!params.has(viewSearchKey)) return withQuery(homePath, params);
  const requested = params.get(viewSearchKey);
  const view = isWorkspaceView(requested) ? requested : "overview";
  params.delete(viewSearchKey);
  return withQuery(viewPaths[view], params);
}

/**
 * The view search string the workspace session reads for a location
 * (`/controls?control=…` → `?view=controls&control=…`). The home path keeps its search as is.
 */
export function viewSearchForLocation(pathname: string, search: string): string {
  const params = new URLSearchParams(search);
  const view = trimTrailingSlash(pathname) === homePath ? undefined : viewForPath(pathname);
  if (view === undefined) {
    const query = params.toString();
    return query ? `?${query}` : "";
  }
  params.delete(viewSearchKey);
  const rest = params.toString();
  return `?${viewSearchKey}=${view}${rest ? `&${rest}` : ""}`;
}

/** True when a home-path search still uses the legacy `?view=` form and must move to its path. */
export function isLegacyViewSearch(search: string): boolean {
  return new URLSearchParams(search).has(viewSearchKey);
}
