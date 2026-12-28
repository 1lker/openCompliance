import type { MouseEvent as ReactMouseEvent } from "react";
import type { Check, CheckCursor, CheckSummary, WorkspaceAccess } from "../api";
import type { ConfirmedReview404 } from "../AuditorReview";
import type { RetentionBlocker } from "../evidence-retention/types";
import {
  canonicalOrLegacyViewForPath,
  hrefForViewSearch,
  isProcessingActivityRecordPath,
  legacyProcessingActivityRecordId,
  processingActivityRecordHref,
  viewSearchForLocation,
} from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { lacksViewCapability, reachesSection } from "./capabilities";
import type { ProtectedView, VerifiedReview404, WorkspaceState, WorkspaceView } from "./types";

export const SETTINGS_SECTION_VIEWS = [
  "setup-check",
  "members",
  "scim",
  "api-tokens",
  "ai-assistants",
  "notifications",
  "program-scope",
  "responsibilities",
  "program-profile",
  "evidence-retention",
  "activity",
  "migrations",
] as const satisfies readonly WorkspaceView[];

export const PRIVACY_AREA_VIEWS = [
  "data-subject-requests",
  "cookie-banner",
  "dpias",
  "transfer-assessments",
  "processing-activities",
] as const satisfies readonly WorkspaceView[];

export const AUDITS_AREA_VIEWS = [
  "engagements",
  "internal-audits",
  "access-reviews",
  "questionnaires",
  "trends",
  "soc2-documents",
  "findings",
] as const satisfies readonly WorkspaceView[];

export function parseView(search: string): WorkspaceView {
  const requestedView = new URLSearchParams(search).get("view");
  return requestedView === "evidence"
    || requestedView === "evidence-retention"
    || requestedView === "engagements"
    || requestedView === "findings"
    || requestedView === "internal-audits"
    || requestedView === "access-reviews"
    || requestedView === "questionnaires"
    || requestedView === "trends"
    || requestedView === "soc2-documents"
    || requestedView === "controls"
    || requestedView === "program-scope"
    || requestedView === "responsibilities"
    || requestedView === "program-profile"
    || requestedView === "governance"
    || requestedView === "risk-register"
    || requestedView === "people"
    || requestedView === "incidents"
    || requestedView === "vendors"
    || requestedView === "changes"
    || requestedView === "applicability-statements"
    || requestedView === "policies"
    || requestedView === "assigned-policies"
    || requestedView === "members"
    || requestedView === "scim"
    || requestedView === "api-tokens"
    || requestedView === "ai-assistants"
    || requestedView === "my-work"
    || requestedView === "inbox"
    || requestedView === "activity"
    || requestedView === "github"
    || requestedView === "frameworks"
    || requestedView === "iso27001-isms"
    || requestedView === "hipaa-risk-assessment"
    || requestedView === "google-workspace"
    || requestedView === "google-cloud"
    || requestedView === "slack"
    || requestedView === "email-domains"
    || requestedView === "websites"
    || requestedView === "azure"
    || requestedView === "aws"
    || requestedView === "entra"
    || requestedView === "okta"
    || requestedView === "rippling"
    || requestedView === "jumpcloud"
    || requestedView === "supabase"
    || requestedView === "vercel"
    || requestedView === "cloudflare"
    || requestedView === "netlify"
    || requestedView === "render"
    || requestedView === "digitalocean"
    || requestedView === "mongodb-atlas"
    || requestedView === "intune"
    || requestedView === "jamf-pro"
    || requestedView === "kandji"
    || requestedView === "azure-devops"
    || requestedView === "bitbucket"
    || requestedView === "gitlab"
    || requestedView === "crowdstrike-falcon"
    || requestedView === "microsoft-defender-endpoint"
    || requestedView === "datadog"
    || requestedView === "knowbe4"
    || requestedView === "onepassword"
    || requestedView === "pagerduty"
    || requestedView === "bamboohr"
    || requestedView === "deel"
    || requestedView === "jira"
    || requestedView === "linear"
    || requestedView === "snyk"
    || requestedView === "fleet"
    || requestedView === "personio"
    || requestedView === "hibob"
    || requestedView === "auth0"
    || requestedView === "oci"
    || requestedView === "anthropic"
    || requestedView === "openai"
    || requestedView === "clerk"
    || requestedView === "doppler"
    || requestedView === "hetzner"
    || requestedView === "terraform"
    || requestedView === "kubernetes"
    || requestedView === "sentry"
    || requestedView === "posthog"
    || requestedView === "notion"
    || requestedView === "confluence"
    || requestedView === "zendesk"
    || requestedView === "tailscale"
    || requestedView === "sentinelone"
    || requestedView === "sophos-central"
    || requestedView === "snowflake"
    || requestedView === "tenable-vm"
    || requestedView === "qualys-vmdr"
    || requestedView === "people-joins"
    || requestedView === "setup-check"
    || requestedView === "migrations"
    || requestedView === "connectors"
    || requestedView === "notifications"
    || requestedView === "tests"
    || requestedView === "prowler-scans"
    || requestedView === "task-sync"
    || requestedView === "connector-coverage"
    || requestedView === "assets"
    || requestedView === "cookie-banner"
    || requestedView === "dpias"
    || requestedView === "transfer-assessments"
    || requestedView === "processing-activities"
    || requestedView === "data-subject-requests"
    || requestedView === "vulnerabilities"
    || requestedView === "trust-center"
    || requestedView === "settings"
    || requestedView === "privacy"
    || requestedView === "audits"
    ? requestedView
    : "overview";
}

export function isCheckView(view: WorkspaceView): view is "overview" | "evidence" {
  return view === "overview" || view === "evidence";
}

export function isSessionView(view: WorkspaceView): view is Exclude<ProtectedView, "overview" | "evidence"> {
  return view === "engagements" || view === "findings" || view === "internal-audits" || view === "access-reviews" || view === "questionnaires" || view === "trends" || view === "soc2-documents" || view === "controls" || view === "activity" || view === "members" || view === "scim" || view === "api-tokens" || view === "ai-assistants"
    || view === "program-scope" || view === "responsibilities" || view === "program-profile" || view === "governance" || view === "risk-register" || view === "people" || view === "incidents" || view === "vendors" || view === "changes" || view === "applicability-statements" || view === "policies"
    || view === "assigned-policies" || view === "frameworks" || view === "iso27001-isms" || view === "hipaa-risk-assessment" || view === "my-work" || view === "inbox" || view === "google-workspace" || view === "email-domains" || view === "websites"
    || view === "google-cloud" || view === "slack" || view === "azure" || view === "aws" || view === "entra" || view === "okta" || view === "rippling" || view === "jumpcloud" || view === "supabase" || view === "vercel" || view === "cloudflare" || view === "netlify" || view === "render" || view === "digitalocean" || view === "mongodb-atlas" || view === "intune" || view === "jamf-pro" || view === "kandji"
    || view === "azure-devops" || view === "bitbucket" || view === "gitlab"
    || view === "crowdstrike-falcon" || view === "microsoft-defender-endpoint" || view === "datadog" || view === "knowbe4" || view === "onepassword" || view === "pagerduty"
    || view === "bamboohr" || view === "deel" || view === "jira" || view === "linear" || view === "snyk" || view === "fleet" || view === "personio" || view === "hibob" || view === "auth0" || view === "anthropic" || view === "oci" || view === "openai" || view === "clerk" || view === "doppler" || view === "hetzner" || view === "terraform" || view === "kubernetes" || view === "sentry" || view === "posthog" || view === "notion" || view === "confluence" || view === "zendesk" || view === "tailscale" || view === "sentinelone" || view === "sophos-central" || view === "snowflake" || view === "tenable-vm" || view === "qualys-vmdr" || view === "people-joins"
    || view === "setup-check" || view === "migrations" || view === "connectors" || view === "notifications" || view === "tests"
    || view === "connector-coverage" || view === "assets" || view === "trust-center" || view === "github" || view === "cookie-banner" || view === "processing-activities" || view === "dpias" || view === "transfer-assessments" || view === "data-subject-requests" || view === "vulnerabilities" || view === "prowler-scans" || view === "task-sync" || view === "evidence-retention"
    || view === "settings" || view === "privacy" || view === "audits";
}

export function isProtectedView(view: WorkspaceView): view is ProtectedView {
  return isCheckView(view) || isSessionView(view);
}

export function isReadyWorkspaceState(
  state: WorkspaceState,
): state is Extract<WorkspaceState, { kind: "overview_ready" | "ready" | "session_ready" }> {
  return (
    state.kind === "overview_ready"
    || state.kind === "ready"
    || state.kind === "session_ready"
  );
}

export function isDataViewReady(view: WorkspaceView, state: WorkspaceState): boolean {
  return (
    (view === "overview" && state.kind === "overview_ready")
    || (view === "evidence" && state.kind === "ready")
  );
}

export function hasProtectedStateScope(
  access: WorkspaceAccess | undefined,
  state: WorkspaceState,
): boolean {
  return (
    access !== undefined
    || (state.kind === "ready" && state.evidence.access != null)
    || (state.kind === "overview_ready" && state.overview.access != null)
  );
}

export function isRoleRestricted(
  access: WorkspaceAccess | undefined,
  view: WorkspaceView,
): boolean {
  if (!access) return false;
  if (view === "settings") return SETTINGS_SECTION_VIEWS.every((child) => isRoleRestricted(access, child));
  if (view === "privacy") return PRIVACY_AREA_VIEWS.every((child) => isRoleRestricted(access, child));
  if (view === "audits") return AUDITS_AREA_VIEWS.every((child) => isRoleRestricted(access, child));
  if (lacksViewCapability(access, view)) return true;
  if (view === "my-work" || view === "assigned-policies" || view === "inbox") return access.workspaceId === "demo";
  // Every member connects their own assistant, external roles too: it reads with their own narrow access, and Settings
  // holds only this section for them (DESIGN.md Navigation map).
  if (view === "ai-assistants") return access.workspaceId === "demo";
  // Every member chooses which events reach them; Settings, Notifications shows the workspace's channels and log only to
  // those who administer it.
  if (view === "notifications") return access.workspaceId === "demo";
  if (access.role === "participant") return view !== "changes" || access.workspaceId === "demo";
  if (view === "governance") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "changes") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "google-workspace") return access.role !== "operator";
  // The public demo lists the connectors too, none of them enabled, so each connector's page has a way in.
  if (view === "connectors") return access.role !== "operator";
  if (view === "google-cloud") return access.role !== "operator" || access.workspaceId === "demo";
  if (view === "slack") return access.role !== "operator" || access.workspaceId === "demo";
  if (view === "vendors") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "internal-audits") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "access-reviews") return access.workspaceId === "demo" || access.role !== "operator";
  if (view === "trends") return access.workspaceId === "demo" || access.role !== "operator";
  if (view === "questionnaires") return access.workspaceId === "demo" || access.role !== "operator";
  if (view === "soc2-documents") return access.workspaceId === "demo" || access.role !== "operator";
  if (view === "people") return access.workspaceId === "demo" || access.role !== "operator";
  if (view === "incidents") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "dpias") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "transfer-assessments") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "data-subject-requests") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "vulnerabilities") return access.workspaceId === "demo" || (access.role !== "operator" && access.role !== "reviewer");
  if (view === "tests") return (access.role !== "operator" && access.role !== "reviewer") || access.workspaceId === "demo";
  return (
    ((view === "controls" || view === "activity" || view === "members" || view === "scim" || view === "api-tokens" || view === "program-scope" || view === "responsibilities" || view === "program-profile" || view === "risk-register" || view === "applicability-statements" || view === "policies" || view === "frameworks" || view === "iso27001-isms" || view === "hipaa-risk-assessment" || view === "setup-check" || view === "migrations" || view === "connector-coverage" || view === "assets" || view === "email-domains" || view === "websites" || view === "trust-center" || view === "azure" || view === "aws" || view === "entra" || view === "okta" || view === "rippling" || view === "jumpcloud" || view === "supabase" || view === "vercel" || view === "cloudflare" || view === "netlify" || view === "render" || view === "digitalocean" || view === "mongodb-atlas" || view === "intune" || view === "jamf-pro" || view === "kandji" || view === "azure-devops" || view === "bitbucket" || view === "gitlab" || view === "crowdstrike-falcon" || view === "microsoft-defender-endpoint" || view === "datadog" || view === "knowbe4" || view === "onepassword" || view === "pagerduty" || view === "bamboohr" || view === "deel" || view === "jira" || view === "linear" || view === "snyk" || view === "fleet" || view === "anthropic" || view === "oci" || view === "openai" || view === "clerk" || view === "doppler" || view === "hetzner" || view === "terraform" || view === "kubernetes" || view === "sentry" || view === "posthog" || view === "notion" || view === "confluence" || view === "zendesk" || view === "tailscale" || view === "personio" || view === "hibob" || view === "auth0" || view === "sentinelone" || view === "sophos-central" || view === "snowflake" || view === "tenable-vm" || view === "qualys-vmdr" || view === "people-joins" || view === "cookie-banner" || view === "processing-activities" || view === "prowler-scans" || view === "task-sync" || view === "evidence-retention")
      && (access.role !== "operator" || access.workspaceId === "demo"))
    || (access.role === "tester"
      && (view === "overview" || view === "evidence" || view === "engagements" || view === "github"))
    || (access.role === "reviewer" && (view === "overview" || view === "findings" || view === "github"))
  );
}

/**
 * The view a role starts on after sign-in, and the one its denied state leads back to: the member's own
 * work queue, or the list that holds their work where the queue is closed. An operator keeps Overview,
 * unless their capabilities do not reach it (a Contributor, an Administrator), and then starts on their work.
 */
export function roleStartView(
  access: WorkspaceAccess,
): "overview" | "my-work" | "engagements" | "findings" | "assigned-policies" {
  if (access.role === "operator") return isRoleRestricted(access, "overview") ? "my-work" : "overview";
  if (!isRoleRestricted(access, "my-work")) return "my-work";
  return access.role === "reviewer" ? "engagements" : access.role === "tester" ? "findings" : "assigned-policies";
}

export function isRouteRestricted(
  access: WorkspaceAccess | undefined,
  view: WorkspaceView,
  evidenceSessionRoute: boolean,
  evidenceRequestsRoute = false,
  evidenceDocumentsRoute = false,
  evidenceExceptionsRoute = false,
): boolean {
  return isRoleRestricted(access, view)
    || (evidenceSessionRoute && access !== undefined && (access.role !== "operator" || access.workspaceId === "demo"))
    || (evidenceRequestsRoute && access !== undefined && !reachesSection(access, "evidenceRegister"))
    || (evidenceDocumentsRoute && access !== undefined && !reachesSection(access, "evidenceDocuments"))
    || (evidenceExceptionsRoute && access !== undefined && !reachesSection(access, "exceptionReadiness"));
}

export function accessFailure(error: unknown): WorkspaceState {
  if (error instanceof ApiError && error.status === 401) return { kind: "sign_in" };
  if (error instanceof ApiError && error.status === 403) return { kind: "denied" };
  return { kind: "error" };
}

export type NavigationClickEvent = ReactMouseEvent | globalThis.MouseEvent;

export function resolveInternalNavigationTarget(
  event: NavigationClickEvent,
  origin: string,
): { href: string; search: string; link: HTMLAnchorElement } | null {
  if (
    event.defaultPrevented
    || event.button !== 0
    || event.metaKey
    || event.ctrlKey
    || event.shiftKey
    || event.altKey
  ) {
    return null;
  }
  const link = event.currentTarget instanceof HTMLAnchorElement
    ? event.currentTarget
    : event.target instanceof Element
      ? event.target.closest<HTMLAnchorElement>("a[href]")
      : null;
  if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self")) {
    return null;
  }
  const destination = new URL(link.href);
  if (destination.origin !== origin || canonicalOrLegacyViewForPath(destination.pathname) === undefined) {
    return null;
  }
  // The browser itself follows a link to a part of this page, and one to "/#…", which can carry a sign-in code.
  if (destination.hash && (destination.pathname === "/" || isCurrentPage(destination))) {
    return null;
  }
  const search = viewSearchForLocation(destination.pathname, destination.search);
  const requested = new URLSearchParams(search).get("view");
  if (requested !== null && parseView(search) !== requested) {
    return null;
  }
  const legacyActivityId = legacyProcessingActivityRecordId(destination.pathname);
  const href = isProcessingActivityRecordPath(destination.pathname)
    ? `${destination.pathname}${destination.search}`
    : legacyActivityId !== undefined
      ? processingActivityRecordHref(legacyActivityId, new URLSearchParams(destination.search))
      : hrefForViewSearch(search);
  return { href: `${href}${destination.hash}`, search, link };
}

function isCurrentPage(destination: URL): boolean {
  return destination.pathname === window.location.pathname && destination.search === window.location.search;
}

function summarize(check: Check, previous?: CheckSummary): CheckSummary {
  return {
    id: check.id,
    title: check.title,
    repository: check.repository,
    checkedAt: check.checkedAt,
    status: check.status,
    ...(check.source ? { provider: check.source.provider } : {}),
    ...(previous?.retentionDueAt !== undefined ? { retentionDueAt: previous.retentionDueAt } : {}),
    ...(check.selfReported ? { selfReported: check.selfReported } : {}),
  };
}

export function selectWorkspaceChecks(
  state: WorkspaceState,
  reviewedByCheckId: Record<string, Check>,
  view: WorkspaceView,
  search: string,
): {
  checks: CheckSummary[];
  nextCursor: CheckCursor | null;
  requested: Check | undefined;
  selected: Check | undefined;
  selectedRetentionDueAt: string | null;
  /** Active holders of `selected` from its detail read; absent when that read carried none. */
  selectedBlockers: RetentionBlocker[] | undefined;
  /** The check the URL names while its detail is still being read; the list stays and the detail loads. */
  openingId: string | null;
  /** The detail read for the check in the URL answered 404. */
  unavailable: boolean;
  /** The detail read for the opened check failed (e.g. HTTP 500) while the Checks list itself loaded. */
  detailFailed: boolean;
  /** The check whose detail read failed, so the list keeps its selection while the detail pane offers Retry. */
  failedCheckId: string | null;
} {
  const requestedId = view === "evidence" ? new URLSearchParams(search).get("check") : null;
  const ready = state.kind === "ready" ? state : undefined;
  const evidence = ready?.evidence;
  const checks = (evidence?.checks ?? []).map((entry) => {
    const reviewed = reviewedByCheckId[entry.id];
    return reviewed ? summarize(reviewed, entry) : entry;
  });
  const reviewedCheck = evidence?.selected && reviewedByCheckId[evidence.selected.id];
  // A review answers with the check alone; the scope decision and the test's instructions come only with the check's own read.
  const opened = evidence?.selected && reviewedCheck
    ? { ...reviewedCheck, outOfScope: evidence.selected.outOfScope, howToFix: evidence.selected.howToFix }
    : evidence?.selected;
  const detailRead = evidence !== undefined && (requestedId === null || evidence.openedId === requestedId);
  const detailFailed = detailRead && evidence.detailFailed === true;
  const requested = requestedId !== null && detailRead ? opened : undefined;
  // When the read of the check in the URL failed, the last detail that loaded stays beside the list.
  const readFailed = requestedId !== null && ready?.stale === true && !detailRead;
  const selected = requestedId === null || readFailed ? opened : requested;
  const selectedRetentionDueAt = selected
    ? (evidence?.selectedRetentionDueAt ?? checks.find((entry) => entry.id === selected.id)?.retentionDueAt ?? null)
    : null;
  const selectedBlockers = selected && evidence?.selected?.id === selected.id ? evidence.selectedBlockers : undefined;
  const unavailable = requestedId !== null && detailRead && opened === undefined && !detailFailed;
  const openingId = requestedId !== null && ready !== undefined && !detailRead && !readFailed ? requestedId : null;
  const failedCheckId = detailFailed ? evidence.openedId : null;
  return {
    checks,
    nextCursor: evidence?.nextCursor ?? null,
    requested,
    selected,
    selectedRetentionDueAt,
    selectedBlockers,
    openingId,
    unavailable,
    detailFailed,
    failedCheckId,
  };
}

export function resolveConfirmedReview404(
  verifiedReview404: VerifiedReview404 | undefined,
  access: WorkspaceAccess | undefined,
  selected: Check | undefined,
  navRevision: number,
): ConfirmedReview404 | undefined {
  if (
    !verifiedReview404
    || !access
    || !selected
    || verifiedReview404.workspaceId !== access.workspaceId
    || verifiedReview404.memberId !== access.memberId
    || verifiedReview404.role !== access.role
    || verifiedReview404.checkId !== selected.id
    || verifiedReview404.navRevision !== navRevision
  ) {
    return undefined;
  }
  return verifiedReview404.kind === "review"
    ? { kind: "review", navRevision: verifiedReview404.navRevision }
    : { kind: "snapshot", digest: verifiedReview404.digest, navRevision: verifiedReview404.navRevision };
}
