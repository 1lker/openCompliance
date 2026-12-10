import type { WorkspaceView } from "../workspace-session/types";

/** The home path shows the overview (an operator's Home); a role that cannot see it is sent on to its start screen. */
export const homePath = "/";

/** URL path of every workspace view. */
export const viewPaths = {
  overview: "/overview",
  evidence: "/evidence",
  "evidence-retention": "/evidence-retention",
  engagements: "/audit-engagements",
  findings: "/external-findings",
  "internal-audits": "/internal-audits",
  controls: "/controls",
  "program-scope": "/program-scope",
  "risk-register": "/risk-register",
  incidents: "/incidents",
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
  "iso27001-isms": "/iso-27001",
  "google-workspace": "/google-workspace",
  "google-cloud": "/google-cloud",
  slack: "/slack",
  "email-domains": "/email-domains",
  azure: "/azure",
  aws: "/aws",
  entra: "/entra",
  okta: "/okta",
  rippling: "/rippling",
  jumpcloud: "/jumpcloud",
  supabase: "/supabase",
  vercel: "/vercel",
  cloudflare: "/cloudflare",
  netlify: "/netlify",
  heroku: "/heroku",
  render: "/render",
  digitalocean: "/digitalocean",
  "mongodb-atlas": "/mongodb-atlas",
  intune: "/intune",
  "jamf-pro": "/jamf-pro",
  kandji: "/kandji",
  "azure-devops": "/azure-devops",
  bitbucket: "/bitbucket",
  gitlab: "/gitlab",
  "crowdstrike-falcon": "/crowdstrike-falcon",
  "microsoft-defender-endpoint": "/microsoft-defender-endpoint",
  datadog: "/datadog",
  knowbe4: "/knowbe4",
  onepassword: "/onepassword",
  pagerduty: "/pagerduty",
  bamboohr: "/bamboohr",
  deel: "/deel",
  jira: "/jira",
  linear: "/linear",
  snyk: "/snyk",
  "setup-check": "/setup-check",
  migrations: "/migrations",
  connectors: "/connectors",
  notifications: "/notifications",
  tests: "/tests",
  "prowler-scans": "/prowler-scans",
  "connector-coverage": "/connector-coverage",
  "processing-activities": "/processing-activities",
  "data-subject-requests": "/data-subject-requests",
  vulnerabilities: "/vulnerabilities",
  "trust-center": "/trust-center",
} as const satisfies Record<WorkspaceView, `/${string}`>;

const viewSearchKey = "view";
const vulnerabilityRecordPath = /^\/vulnerabilities\/([^/]+)$/;
const vulnerabilityRecordSearchKey = "vulnerability";
const prowlerScanRecordPath = /^\/prowler-scans\/([^/]+)$/;
const prowlerScanRecordSearchKey = "scan";
const controlRecordPathPrefix = `${viewPaths.controls}/`;
const controlPathSearchKey = "controlId";
const policyRecordPathPrefix = `${viewPaths.policies}/`;
const policyPathSearchKey = "policyId";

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
  if (!path.startsWith(processingActivitiesPrefix)) return false;
  const segment = path.slice(processingActivitiesPrefix.length);
  return segment.length > 0 && !segment.includes("/");
}

/** Link to a single processing activity record page with optional search parameters. */
export function processingActivityRecordHref(
  activityId: string,
  params?: Record<string, string> | URLSearchParams,
): string {
  return withQuery(`${viewPaths["processing-activities"]}/${encodeURIComponent(activityId)}`, new URLSearchParams(params));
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

const incidentDetailPrefix = "/incidents/";

function incidentDetailIdFromPath(pathname: string): string | null {
  const path = trimTrailingSlash(pathname);
  if (!path.startsWith(incidentDetailPrefix)) return null;
  const segment = path.slice(incidentDetailPrefix.length);
  if (!segment || segment.includes("/")) return null;
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

function controlRecordIdForPath(path: string): string | undefined {
  if (!path.startsWith(controlRecordPathPrefix)) return undefined;
  const segment = path.slice(controlRecordPathPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function policyRecordIdForPath(path: string): string | undefined {
  if (!path.startsWith(policyRecordPathPrefix)) return undefined;
  const segment = path.slice(policyRecordPathPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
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
  if (isProcessingActivityRecordPath(path)) return "processing-activities";
  if (path === `${changeDetailPrefix}$changeId` || changeDetailSegment(path) !== undefined) return "changes";
  if (incidentDetailIdFromPath(path) !== null) return "incidents";
  return viewByPath.get(path)
    ?? (vulnerabilityRecordPath.test(path) ? "vulnerabilities" : undefined)
    ?? (prowlerScanRecordPath.test(path) ? "prowler-scans" : undefined)
    ?? (controlRecordIdForPath(path) !== undefined ? "controls" : undefined)
    ?? (policyRecordIdForPath(path) !== undefined ? "policies" : undefined);
}

function withQuery(path: string, params: URLSearchParams) {
  const query = params.toString();
  return query ? `${path}?${query}` : path;
}

/** Link to a workspace view with the search parameters that view reads. */
export function workspaceHref(view: WorkspaceView, params?: Record<string, string> | URLSearchParams): string {
  return withQuery(viewPaths[view], new URLSearchParams(params));
}

/** Link to one vulnerability record page (`/vulnerabilities/<id>`). */
export function vulnerabilityRecordHref(id: string, params?: Record<string, string> | URLSearchParams): string {
  return withQuery(`${viewPaths.vulnerabilities}/${encodeURIComponent(id)}`, new URLSearchParams(params));
}

/** Link to one Prowler scan record page (`/prowler-scans/<id>`). */
export function prowlerScanRecordHref(id: string, params?: Record<string, string> | URLSearchParams): string {
  return withQuery(`${viewPaths["prowler-scans"]}/${encodeURIComponent(id)}`, new URLSearchParams(params));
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
  if (view === "vulnerabilities") {
    const recordId = params.get(vulnerabilityRecordSearchKey);
    if (recordId && !recordId.includes("/")) {
      params.delete(vulnerabilityRecordSearchKey);
      return withQuery(`${viewPaths.vulnerabilities}/${encodeURIComponent(recordId)}`, params);
    }
  }
  if (view === "prowler-scans") {
    const scanId = params.get(prowlerScanRecordSearchKey);
    if (scanId && !scanId.includes("/")) {
      params.delete(prowlerScanRecordSearchKey);
      return withQuery(`${viewPaths["prowler-scans"]}/${encodeURIComponent(scanId)}`, params);
    }
  }
  if (view === "changes" && params.has("changeId")) {
    const changeId = params.get("changeId");
    params.delete("changeId");
    if (changeId) return withQuery(`${changeDetailPrefix}${encodeURIComponent(changeId)}`, params);
  }
  if (view === "incidents") {
    const incidentId = params.get("incident");
    if (incidentId) {
      params.delete("incident");
      return withQuery(`${viewPaths.incidents}/${encodeURIComponent(incidentId)}`, params);
    }
  }
  if (view === "controls") {
    const controlId = params.get(controlPathSearchKey);
    if (controlId) {
      params.delete(controlPathSearchKey);
      return withQuery(`${controlRecordPathPrefix}${encodeURIComponent(controlId)}`, params);
    }
  }
  if (view === "policies") {
    const policyId = params.get(policyPathSearchKey);
    if (policyId && !policyId.includes("/")) {
      params.delete(policyPathSearchKey);
      return withQuery(`${policyRecordPathPrefix}${encodeURIComponent(policyId)}`, params);
    }
  }
  return withQuery(viewPaths[view], params);
}

/**
 * The view search string the workspace session reads for a location
 * (`/controls?control=…` → `?view=controls&control=…`). The home path keeps its search as is.
 */
export function viewSearchForLocation(pathname: string, search: string): string {
  const params = new URLSearchParams(search);
  const path = trimTrailingSlash(pathname);
  const view = path === homePath ? undefined : viewForPath(path);
  if (view === undefined) {
    const query = params.toString();
    return query ? `?${query}` : "";
  }
  params.delete(viewSearchKey);
  const recordMatch = vulnerabilityRecordPath.exec(path);
  if (recordMatch?.[1]) {
    let decoded = recordMatch[1];
    try {
      decoded = decodeURIComponent(recordMatch[1]);
    } catch {
      // Keep malformed percent-encoding as-is so the record screen treats it as not found.
    }
    params.set(vulnerabilityRecordSearchKey, decoded);
  }
  const prowlerScanMatch = prowlerScanRecordPath.exec(path);
  if (prowlerScanMatch?.[1]) {
    let decoded = prowlerScanMatch[1];
    try {
      decoded = decodeURIComponent(prowlerScanMatch[1]);
    } catch {
      // Keep malformed percent-encoding as-is so the record screen treats it as not found.
    }
    params.set(prowlerScanRecordSearchKey, decoded);
  }
  if (view === "changes") {
    const changeId = changeDetailSegment(path);
    if (changeId !== undefined && changeId !== "$changeId") params.set("changeId", changeId);
  }
  if (view === "incidents") {
    const incidentId = incidentDetailIdFromPath(path);
    if (incidentId !== null) params.set("incident", incidentId);
  }
  if (view === "controls") {
    const controlId = controlRecordIdForPath(path);
    if (controlId !== undefined) params.set(controlPathSearchKey, controlId);
    else params.delete(controlPathSearchKey);
  }
  if (view === "policies") {
    const policyId = policyRecordIdForPath(path);
    if (policyId !== undefined) params.set(policyPathSearchKey, policyId);
    else params.delete(policyPathSearchKey);
  }
  const rest = params.toString();
  return `?${viewSearchKey}=${view}${rest ? `&${rest}` : ""}`;
}

/** True when a home-path search still uses the legacy `?view=` form and must move to its path. */
export function isLegacyViewSearch(search: string): boolean {
  return new URLSearchParams(search).has(viewSearchKey);
}

/** True when `search` carries a legacy `?view=` parameter naming a known workspace view. */
export function isKnownLegacyViewSearch(search: string): boolean {
  return isWorkspaceView(new URLSearchParams(search).get(viewSearchKey));
}

/** True when `search` carries a legacy `?view=` parameter that names no workspace view. */
export function isUnknownLegacyViewSearch(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.has(viewSearchKey) && !isWorkspaceView(params.get(viewSearchKey));
}

/** True when no workspace screen answers this location (an unknown path, or an unknown legacy `?view=` on `/`). */
export function isUnknownWorkspaceLocation(pathname: string, search: string): boolean {
  const path = trimTrailingSlash(pathname);
  if (path === homePath) return isUnknownLegacyViewSearch(search);
  return viewForPath(path) === undefined && !isKnownLegacyViewSearch(search);
}

/** Public anonymous Trust Center route pattern (`/trust/$slug`), mounted outside the workspace shell. */
export const publicTrustCenterPath = "/trust/$slug";

/** Link to a workspace's anonymous public Trust Center page. */
export function publicTrustCenterHref(slug: string): string {
  return `/trust/${encodeURIComponent(slug)}`;
}

/** True when a pathname addresses the anonymous public Trust Center route (`/trust/<slug>`). */
export function isPublicTrustCenterPath(pathname: string): boolean {
  const path = trimTrailingSlash(pathname);
  return path.startsWith("/trust/") && path.length > "/trust/".length && !path.slice("/trust/".length).includes("/");
}
