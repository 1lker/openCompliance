import type { WorkspaceView } from "../workspace-session/types";

/** The home path shows the overview (an operator's Home); a role that cannot see it is sent on to its start screen. */
export const homePath = "/";

/** URL path of every workspace view. */
export const viewPaths = {
  overview: "/overview",
  evidence: "/evidence",
  "evidence-retention": "/settings/evidence-retention",
  engagements: "/audits/engagements",
  findings: "/audits/findings",
  "internal-audits": "/audits/internal",
  "access-reviews": "/access-reviews",
  questionnaires: "/audits/questionnaires",
  trends: "/audits/trends",
  "soc2-documents": "/audits/soc2-documents",
  controls: "/controls",
  "program-scope": "/settings/program-scope",
  responsibilities: "/settings/responsibilities",
  "program-profile": "/settings/company",
  governance: "/governance",
  "risk-register": "/risk-register",
  people: "/people",
  incidents: "/incidents",
  "applicability-statements": "/applicability-statements",
  policies: "/policies",
  "assigned-policies": "/assigned-policies",
  members: "/settings/members",
  "scim": "/settings/scim",
  "api-tokens": "/settings/api-tokens",
  "ai-assistants": "/settings/ai-assistants",
  activity: "/settings/activity",
  github: "/github",
  "my-work": "/my-work",
  inbox: "/inbox",
  vendors: "/vendors",
  changes: "/changes",
  frameworks: "/frameworks",
  "iso27001-isms": "/iso-27001",
  "hipaa-risk-assessment": "/frameworks/hipaa/risk-assessment",
  "google-workspace": "/google-workspace",
  "google-cloud": "/google-cloud",
  slack: "/slack",
  "email-domains": "/email-domains",
  websites: "/websites",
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
  fleet: "/fleet",
  personio: "/personio",
  hibob: "/hibob",
  auth0: "/auth0",
  tailscale: "/tailscale",
  sentinelone: "/sentinelone",
  oci: "/oci",
  anthropic: "/anthropic",
  openai: "/openai",
  clerk: "/clerk",
  doppler: "/doppler",
  hetzner: "/hetzner",
  terraform: "/terraform",
  kubernetes: "/kubernetes",
  sentry: "/sentry",
  posthog: "/posthog",
  notion: "/notion",
  confluence: "/confluence",
  zendesk: "/zendesk",
  "sophos-central": "/sophos-central",
  snowflake: "/snowflake",
  "tenable-vm": "/tenable-vm",
  "qualys-vmdr": "/qualys-vmdr",
  "people-joins": "/people-joins",
  "setup-check": "/settings/workspace",
  migrations: "/settings/import",
  connectors: "/connectors",
  notifications: "/settings/notifications",
  tests: "/tests",
  "prowler-scans": "/connectors/prowler-scans",
  "task-sync": "/connectors/task-sync",
  "connector-coverage": "/connectors/coverage",
  assets: "/connectors/assets",
  "cookie-banner": "/privacy/cookies",
  "dpias": "/privacy/dpias",
  "transfer-assessments": "/privacy/transfer-assessments",
  "processing-activities": "/privacy/processing-activities",
  "data-subject-requests": "/privacy/requests",
  vulnerabilities: "/vulnerabilities",
  "trust-center": "/trust-center",
  settings: "/settings",
  privacy: "/privacy",
  audits: "/audits",
} as const satisfies Record<WorkspaceView, `/${string}`>;

export const correctiveActionsPath = "/corrective-actions";
const ISO27001_PACK_ID = "shipped/iso-iec-27001/2022";
const viewSearchKey = "view";
const vulnerabilityRecordPath = /^\/vulnerabilities\/([^/]+)$/;
const vulnerabilityRecordSearchKey = "vulnerability";
const prowlerScanRecordPathPrefix = `${viewPaths["prowler-scans"]}/`;
const prowlerScanRecordSearchKey = "scan";
const assetRecordPathPrefix = `${viewPaths.assets}/`;
const assetRecordSearchKey = "asset";
const hipaaAssessmentPathPrefix = `${viewPaths["hipaa-risk-assessment"]}/`;
const hipaaAssessmentSearchKey = "assessment";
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
const legacyProwlerScanRecordPathPrefix = "/prowler-scans/";
const legacyProcessingActivitiesPrefix = "/processing-activities/";

const LEGACY_REDIRECT_VIEW_BY_PATH: ReadonlyMap<string, WorkspaceView> = new Map<string, WorkspaceView>([
  ["/risks", "risk-register"],
  ["/policy", "policies"],
  ["/vendor", "vendors"],
  ["/setup-check", "setup-check"],
  ["/settings/account", "settings"],
  ["/members", "members"],
  ["/tokens", "api-tokens"],
  ["/notifications", "notifications"],
  ["/program-scope", "program-scope"],
  ["/evidence-retention", "evidence-retention"],
  ["/activity", "activity"],
  ["/migrations", "migrations"],
  ["/connector-coverage", "connector-coverage"],
  ["/prowler-scans", "prowler-scans"],
  ["/data-subject-requests", "data-subject-requests"],
  ["/processing-activities", "processing-activities"],
  ["/audit-engagements", "engagements"],
  ["/audits/access-reviews", "access-reviews"],
  ["/internal-audits", "internal-audits"],
  ["/external-findings", "findings"],
]);

/** True when `pathname` is a processing activity record route (`/privacy/processing-activities/<id>` or `$activityId`). */
export function isProcessingActivityRecordPath(pathname: string): boolean {
  const path = trimTrailingSlash(pathname);
  if (!path.startsWith(processingActivitiesPrefix)) return false;
  const segment = path.slice(processingActivitiesPrefix.length);
  return segment.length > 0 && !segment.includes("/");
}

/** Extracts `<id>` from a legacy processing activity record path (`/processing-activities/<id>`). */
export function legacyProcessingActivityRecordId(pathname: string): string | undefined {
  const path = trimTrailingSlash(pathname);
  if (!path.startsWith(legacyProcessingActivitiesPrefix)) return undefined;
  const segment = path.slice(legacyProcessingActivitiesPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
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

function prowlerScanRecordIdForPath(path: string): string | undefined {
  if (!path.startsWith(prowlerScanRecordPathPrefix)) return undefined;
  const segment = path.slice(prowlerScanRecordPathPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    // Keep malformed percent-encoding as-is so the record screen treats it as not found.
    return segment;
  }
}

function assetRecordIdForPath(path: string): string | undefined {
  if (!path.startsWith(assetRecordPathPrefix)) return undefined;
  const segment = path.slice(assetRecordPathPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    // Keep malformed percent-encoding as-is so the record screen treats it as not found.
    return segment;
  }
}

function hipaaAssessmentIdForPath(path: string): string | undefined {
  if (!path.startsWith(hipaaAssessmentPathPrefix)) return undefined;
  const segment = path.slice(hipaaAssessmentPathPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    // Keep malformed percent-encoding as-is so the record screen treats it as not found.
    return segment;
  }
}

function legacyProwlerScanRecordIdForPath(path: string): string | undefined {
  if (!path.startsWith(legacyProwlerScanRecordPathPrefix)) return undefined;
  const segment = path.slice(legacyProwlerScanRecordPathPrefix.length);
  if (!segment || segment.includes("/")) return undefined;
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function legacyRedirectViewForPath(path: string): WorkspaceView | undefined {
  return LEGACY_REDIRECT_VIEW_BY_PATH.get(path)
    ?? (legacyProwlerScanRecordIdForPath(path) !== undefined ? "prowler-scans" : undefined)
    ?? (legacyProcessingActivityRecordId(path) !== undefined ? "processing-activities" : undefined);
}

/** The view a path shows, or undefined when the path is not a workspace route. */
export function viewForPath(pathname: string): WorkspaceView | undefined {
  const path = trimTrailingSlash(pathname);
  if (path === homePath) return "overview";
  if (path === correctiveActionsPath) return "internal-audits";
  if (isProcessingActivityRecordPath(path)) return "processing-activities";
  if (path === `${changeDetailPrefix}$changeId` || changeDetailSegment(path) !== undefined) return "changes";
  if (incidentDetailIdFromPath(path) !== null) return "incidents";
  return viewByPath.get(path)
    ?? (vulnerabilityRecordPath.test(path) ? "vulnerabilities" : undefined)
    ?? (prowlerScanRecordIdForPath(path) !== undefined ? "prowler-scans" : undefined)
    ?? (assetRecordIdForPath(path) !== undefined ? "assets" : undefined)
    ?? (hipaaAssessmentIdForPath(path) !== undefined ? "hipaa-risk-assessment" : undefined)
    ?? (controlRecordIdForPath(path) !== undefined ? "controls" : undefined)
    ?? (policyRecordIdForPath(path) !== undefined ? "policies" : undefined);
}

/** The view a canonical or moved legacy redirect path resolves to, or undefined when unknown. */
export function canonicalOrLegacyViewForPath(pathname: string): WorkspaceView | undefined {
  const path = trimTrailingSlash(pathname);
  return viewForPath(path) ?? legacyRedirectViewForPath(path);
}

function withQuery(path: string, params: URLSearchParams) {
  const query = params.toString();
  return query ? `${path}?${query}` : path;
}

export function isCorrectiveActionQuery(params: URLSearchParams): boolean {
  return Boolean(params.get("nonconformity"))
    || (!params.get("audit") && !params.get("review") && params.get("section") === "corrective-actions");
}

/** Link to a workspace view with the search parameters that view reads. */
export function workspaceHref(view: WorkspaceView, params?: Record<string, string> | URLSearchParams): string {
  const query = new URLSearchParams(params);
  if (view === "internal-audits" && isCorrectiveActionQuery(query)) {
    query.delete("section");
    return withQuery(correctiveActionsPath, query);
  }
  return withQuery(viewPaths[view], query);
}

/** Link to one vulnerability record page (`/vulnerabilities/<id>`). */
export function vulnerabilityRecordHref(id: string, params?: Record<string, string> | URLSearchParams): string {
  return withQuery(`${viewPaths.vulnerabilities}/${encodeURIComponent(id)}`, new URLSearchParams(params));
}

/** Link to one asset's record page (`/connectors/assets/<id>`). */
export function assetRecordHref(id: string, params?: Record<string, string> | URLSearchParams): string {
  return withQuery(`${viewPaths.assets}/${encodeURIComponent(id)}`, new URLSearchParams(params));
}

/** Link to one Prowler scan record page (`/connectors/prowler-scans/<id>`). */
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
  if (view === "overview") {
    return withQuery(homePath, params);
  }
  if (view === "iso27001-isms") {
    const next = new URLSearchParams();
    next.set("pack", params.get("pack") || ISO27001_PACK_ID);
    for (const [key, value] of params) {
      if (key === "pack") continue;
      next.append(key, value);
    }
    return withQuery(viewPaths.frameworks, next);
  }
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
  if (view === "assets") {
    const assetId = params.get(assetRecordSearchKey);
    if (assetId && !assetId.includes("/")) {
      params.delete(assetRecordSearchKey);
      return withQuery(`${viewPaths.assets}/${encodeURIComponent(assetId)}`, params);
    }
  }
  if (view === "hipaa-risk-assessment") {
    const assessmentId = params.get(hipaaAssessmentSearchKey);
    if (assessmentId && !assessmentId.includes("/")) {
      params.delete(hipaaAssessmentSearchKey);
      return withQuery(`${hipaaAssessmentPathPrefix}${encodeURIComponent(assessmentId)}`, params);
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
  return workspaceHref(view, params);
}

/**
 * The view search string the workspace session reads for a location
 * (`/controls?control=…` → `?view=controls&control=…`). The home path keeps its search as is.
 */
export function viewSearchForLocation(pathname: string, search: string): string {
  const params = new URLSearchParams(search);
  // The shell consumes this flag. Strict record parsers only receive the screen's own keys.
  params.delete("embed");
  const path = trimTrailingSlash(pathname);
  const view = path === homePath ? undefined : canonicalOrLegacyViewForPath(path);
  if (view === undefined) {
    const query = params.toString();
    return query ? `?${query}` : "";
  }
  params.delete(viewSearchKey);
  if (path === correctiveActionsPath) params.set("section", "corrective-actions");
  if (view === "iso27001-isms") {
    const next = new URLSearchParams();
    next.set("pack", params.get("pack") || ISO27001_PACK_ID);
    for (const [key, value] of params) {
      if (key === "pack") continue;
      next.append(key, value);
    }
    const rest = next.toString();
    return `?${viewSearchKey}=frameworks${rest ? `&${rest}` : ""}`;
  }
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
  if (view === "prowler-scans") {
    const scanId = prowlerScanRecordIdForPath(path) ?? legacyProwlerScanRecordIdForPath(path);
    if (scanId !== undefined && scanId !== "$scanId") {
      params.set(prowlerScanRecordSearchKey, scanId);
    }
  }
  if (view === "assets") {
    const assetId = assetRecordIdForPath(path);
    if (assetId !== undefined && assetId !== "$assetId") params.set(assetRecordSearchKey, assetId);
  }
  if (view === "hipaa-risk-assessment") {
    const assessmentId = hipaaAssessmentIdForPath(path);
    if (assessmentId !== undefined && assessmentId !== "$assessmentId") params.set(hipaaAssessmentSearchKey, assessmentId);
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
  return canonicalOrLegacyViewForPath(path) === undefined && !isKnownLegacyViewSearch(search);
}

/** Public anonymous Trust Center route pattern (`/trust/$slug`), mounted outside the workspace shell. */
export const publicTrustCenterPath = "/trust/$slug";

/** Link to a workspace's anonymous public Trust Center page. */
export function publicTrustCenterHref(slug: string): string {
  return `/trust/${encodeURIComponent(slug)}`;
}

/** Public page an approved Trust Center access link opens (`/trust/$slug/access/$token`). */
export const publicTrustCenterAccessPath = "/trust/$slug/access/$token";

/** Public page an email's "Turn off these emails" link opens (`/unsubscribe?token=`), outside sign-in. */
export const unsubscribePath = "/unsubscribe";
export const signupPath = "/signup";

/** True when a pathname is a public page that renders without the workspace session: a Trust Center page, company registration or unsubscribe. */
export function isPublicPagePath(pathname: string): boolean {
  return isPublicTrustCenterPath(pathname) || [unsubscribePath, signupPath].includes(trimTrailingSlash(pathname));
}

/**
 * True when a pathname addresses an anonymous public Trust Center page: the page itself
 * (`/trust/<slug>`) or an access link (`/trust/<slug>/access/<token>`).
 */
export function isPublicTrustCenterPath(pathname: string): boolean {
  const path = trimTrailingSlash(pathname);
  if (!path.startsWith("/trust/")) return false;
  const parts = path.slice("/trust/".length).split("/");
  if (parts.length === 1) return parts[0] !== "";
  return parts.length === 3 && parts[0] !== "" && parts[1] === "access" && parts[2] !== "";
}
