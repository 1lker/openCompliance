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
  changes: "/changes",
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

const changeDetailPrefix = `${viewPaths.changes}/`;

function changeDetailSegment(path: string): string | undefined {
  if (!path.startsWith(changeDetailPrefix)) return undefined;
  const segment = path.slice(changeDetailPrefix.length);
  if (segment.length === 0 || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** The view a path shows, or undefined when the path is not a workspace route. */
export function viewForPath(pathname: string): WorkspaceView | undefined {
  const path = trimTrailingSlash(pathname);
  if (path === homePath) return "overview";
  if (path === `${changeDetailPrefix}$changeId` || changeDetailSegment(path) !== undefined) return "changes";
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
  if (view === "changes" && params.has("changeId")) {
    const changeId = params.get("changeId");
    params.delete("changeId");
    if (changeId) return withQuery(`${changeDetailPrefix}${encodeURIComponent(changeId)}`, params);
  }
  return withQuery(viewPaths[view], params);
}

/**
 * The view search string the workspace session reads for a location
 * (`/controls?control=…` → `?view=controls&control=…`). The home path keeps its search as is.
 */
export function viewSearchForLocation(pathname: string, search: string): string {
  const params = new URLSearchParams(search);
  const trimmed = trimTrailingSlash(pathname);
  const view = trimmed === homePath ? undefined : viewForPath(trimmed);
  if (view === undefined) {
    const query = params.toString();
    return query ? `?${query}` : "";
  }
  params.delete(viewSearchKey);
  if (view === "changes") {
    const changeId = changeDetailSegment(trimmed);
    if (changeId !== undefined && changeId !== "$changeId") params.set("changeId", changeId);
  }
  const rest = params.toString();
  return `?${viewSearchKey}=${view}${rest ? `&${rest}` : ""}`;
}

/** True when a home-path search still uses the legacy `?view=` form and must move to its path. */
export function isLegacyViewSearch(search: string): boolean {
  return new URLSearchParams(search).has(viewSearchKey);
}
