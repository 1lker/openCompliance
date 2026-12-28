import { i18n } from "../i18n";
import type { WorkspaceAccess } from "../api";
import type { SavedScrollPosition } from "../routes/scrollRestoration";
import { isRecord } from "../shared/decoders";
import { views, type ViewKey } from "../workspace-nav";
import type { WorkspaceView } from "../workspace-session/types";

/** Top-level navigation areas matching the canonical outer rail (IAN-601). */
export type NavAreaKey =
  | "my-work"
  | "inbox"
  | "home"
  | "evidence"
  | "tests"
  | "connectors"
  | "vulnerabilities"
  | "controls"
  | "frameworks"
  | "policies"
  | "people"
  | "assigned-policies"
  | "risk-register"
  | "governance"
  | "vendors"
  | "incidents"
  | "changes"
  | "privacy"
  | "audits"
  | "trust-center"
  | "settings";

/** Any routed workspace view, including container routes (`settings`, `privacy`, `audits`). */
export type ArrivalView = WorkspaceView | "settings" | "privacy" | "audits";

/**
 * Cross-area arrival metadata stored on `window.history.state.ocArrivalOrigin` so the destination
 * page can render an arrival back link naming where the reader came from and return them to the
 * exact URL, filters, page, and scroll position.
 */
export type ArrivalOrigin = {
  label: string;
  href: string;
  area: NavAreaKey;
  readonly sessionScope: string;
  scroll: SavedScrollPosition;
  /** Always 1: an arrival origin lives only on the arrival page, so Back unwinds directly. */
  depth: number;
};

export const ARRIVAL_ORIGIN_STATE_KEY = "ocArrivalOrigin";

const NAV_AREA_KEYS: ReadonlySet<string> = new Set<NavAreaKey>([
  "my-work",
  "inbox",
  "home",
  "evidence",
  "tests",
  "connectors",
  "vulnerabilities",
  "controls",
  "frameworks",
  "policies",
  "people",
  "assigned-policies",
  "risk-register",
  "governance",
  "vendors",
  "incidents",
  "changes",
  "privacy",
  "audits",
  "trust-center",
  "settings",
]);

const AREA_BY_VIEW: Record<ArrivalView, NavAreaKey> = {
  overview: "home",
  "my-work": "my-work",
  inbox: "inbox",
  evidence: "evidence",
  tests: "tests",
  vulnerabilities: "vulnerabilities",
  connectors: "connectors",
  "connector-coverage": "connectors",
  assets: "connectors",
  "prowler-scans": "connectors",
  "task-sync": "connectors",
  github: "connectors",
  "google-workspace": "connectors",
  "google-cloud": "connectors",
  slack: "connectors",
  "email-domains": "connectors",
  websites: "connectors",
  azure: "connectors",
  aws: "connectors",
  entra: "connectors",
  okta: "connectors",
  rippling: "connectors",
  jumpcloud: "connectors",
  supabase: "connectors",
  vercel: "connectors",
  cloudflare: "connectors",
  netlify: "connectors",
  render: "connectors",
  digitalocean: "connectors",
  "mongodb-atlas": "connectors",
  intune: "connectors",
  "jamf-pro": "connectors",
  kandji: "connectors",
  "azure-devops": "connectors",
  bitbucket: "connectors",
  gitlab: "connectors",
  "crowdstrike-falcon": "connectors",
  "microsoft-defender-endpoint": "connectors",
  datadog: "connectors",
  knowbe4: "connectors",
  onepassword: "connectors",
  pagerduty: "connectors",
  bamboohr: "connectors",
  deel: "connectors",
  jira: "connectors",
  linear: "connectors",
  snyk: "connectors",
  fleet: "connectors",
  personio: "connectors",
  hibob: "connectors",
  auth0: "connectors",
  tailscale: "connectors",
  sentinelone: "connectors",
  oci: "connectors",
  anthropic: "connectors",
  openai: "connectors",
  clerk: "connectors",
  doppler: "connectors",
  hetzner: "connectors",
  terraform: "connectors",
  kubernetes: "connectors",
  sentry: "connectors",
  posthog: "connectors",
  notion: "connectors",
  confluence: "connectors",
  zendesk: "connectors",
  "sophos-central": "connectors",
  snowflake: "connectors",
  "tenable-vm": "connectors",
  "qualys-vmdr": "connectors",
  "people-joins": "connectors",
  controls: "controls",
  frameworks: "frameworks",
  "iso27001-isms": "frameworks",
  "hipaa-risk-assessment": "frameworks",
  "applicability-statements": "frameworks",
  policies: "policies",
  people: "people",
  "assigned-policies": "assigned-policies",
  "risk-register": "risk-register",
  "governance": "governance",
  vendors: "vendors",
  incidents: "incidents",
  changes: "changes",
  privacy: "privacy",
  "data-subject-requests": "privacy",
  "cookie-banner": "privacy",
  "dpias": "privacy",
  "transfer-assessments": "privacy",
  "processing-activities": "privacy",
  audits: "audits",
  engagements: "audits",
  "internal-audits": "audits",
  "access-reviews": "audits",
  questionnaires: "audits",
  trends: "audits",
  "soc2-documents": "audits",
  findings: "audits",
  "trust-center": "trust-center",
  settings: "settings",
  "setup-check": "settings",
  members: "settings",
  "scim": "settings",
  "api-tokens": "settings",
  "ai-assistants": "settings",
  notifications: "settings",
  "program-scope": "settings",
  responsibilities: "settings",
  "program-profile": "settings",
  "evidence-retention": "settings",
  activity: "settings",
  migrations: "settings",
};

const t = i18n.getFixedT(null, "shell-home");
const ORIGIN_VIEW_LABELS: Partial<Record<ArrivalView, string>> = {
  get settings() { return t("nav.settings"); },
  get "setup-check"() { return t("nav.context", { area: t("nav.settings"), page: t("nav.workspace") }); },
  get members() { return t("nav.context", { area: t("nav.settings"), page: t("nav.members") }); },
  get scim() { return t("nav.context", { area: t("nav.settings"), page: i18n.t("settings.sections.scim") }); },
  get "api-tokens"() { return t("nav.context", { area: t("nav.settings"), page: t("nav.apiTokens") }); },
  get "ai-assistants"() { return t("nav.context", { area: t("nav.settings"), page: t("nav.aiAssistants") }); },
  get notifications() { return t("nav.context", { area: t("nav.settings"), page: t("nav.notifications") }); },
  get "program-scope"() { return t("nav.context", { area: t("nav.settings"), page: t("nav.programScope") }); },
  get responsibilities() { return t("nav.context", { area: t("nav.settings"), page: t("nav.responsibilities") }); },
  get "program-profile"() { return t("nav.context", { area: t("nav.settings"), page: t("nav.companyProfile") }); },
  get "evidence-retention"() { return t("nav.context", { area: t("nav.settings"), page: t("nav.evidenceRetention") }); },
  get activity() { return t("nav.context", { area: t("nav.settings"), page: t("nav.activityLog") }); },
  get migrations() { return t("nav.context", { area: t("nav.settings"), page: t("nav.import") }); },
  get privacy() { return t("nav.privacy"); },
  get audits() { return t("nav.audits"); },
  get "risk-register"() { return t("nav.risks"); },
  get governance() { return i18n.t("governance.title"); },
  get github() { return t("nav.github"); },
  get "iso27001-isms"() { return t("nav.isoIec27001"); },
};

/** Maps a workspace view to its top-level navigation area. */
export function areaOfView(view: ArrivalView): NavAreaKey;
export function areaOfView(view: ArrivalView | undefined): NavAreaKey | undefined;
export function areaOfView(view: ArrivalView | undefined): NavAreaKey | undefined {
  return view ? AREA_BY_VIEW[view] : undefined;
}

/** True when moving between two views crosses top-level navigation areas. */
export function isCrossAreaTransition(
  fromView: ArrivalView | undefined,
  toView: ArrivalView | undefined,
): boolean {
  const fromArea = areaOfView(fromView);
  const toArea = areaOfView(toView);
  return fromArea !== undefined && toArea !== undefined && fromArea !== toArea;
}

/**
 * Container and legacy-alias views that immediately replace-redirect into a canonical child
 * route on mount; preserving the arrival origin across that single redirect keeps the back
 * link on the real landing screen while clearing it on every user navigation afterwards.
 */
const ARRIVAL_REDIRECT_VIEWS: ReadonlySet<ArrivalView> = new Set<ArrivalView>([
  "settings",
  "privacy",
  "audits",
  "applicability-statements",
]);

/**
 * Cross-area arrival origins live on the arrival page only (IAN-772, A3-10, A4-19):
 * - Preserved across in-place `replace` updates on the exact same page surface (switching a
 *   record tab, updating list filters/sort/page, or settling transient URL params), and
 *   across a mount-time container/alias `replace` redirect inside the destination area.
 * - Cleared on every subsequent navigation inside the destination area (breadcrumb click,
 *   inner-sidebar section click, opening another record, or any pushed navigation).
 */
export function shouldPreserveArrivalOrigin({
  replace,
  currentView,
  targetView,
  currentSurface,
  targetSurface,
}: {
  replace: boolean;
  currentView: ArrivalView | undefined;
  targetView: ArrivalView | undefined;
  currentSurface: string;
  targetSurface: string;
}): boolean {
  if (!replace) return false;
  const currentArea = areaOfView(currentView);
  const targetArea = areaOfView(targetView);
  if (currentArea === undefined || targetArea === undefined || currentArea !== targetArea) {
    return false;
  }
  if (currentSurface === targetSurface) return true;
  return currentView !== undefined && ARRIVAL_REDIRECT_VIEWS.has(currentView);
}

/** A record page (`<Page type="record">`): its region is labelled by the record's title. */
const RECORD_PAGE = ".oc-page-region[aria-labelledby]";

function headingTextFromLabelledBy(element: Element | null): string | undefined {
  if (!element || typeof document === "undefined") return undefined;
  const ids = element.getAttribute("aria-labelledby")?.trim();
  if (!ids) return undefined;
  const parts: string[] = [];
  for (const id of ids.split(/\s+/)) {
    const text = document.getElementById(id)?.textContent?.trim();
    if (text) parts.push(text);
  }
  const combined = parts.join(" ").replace(/\s+/g, " ").trim();
  return combined.length > 0 ? combined : undefined;
}

function enclosingRegionHeading(linkEl: Element | null | undefined): string | undefined {
  if (!linkEl) return undefined;
  const section = linkEl.closest('section[aria-labelledby], [role="region"][aria-labelledby]');
  const sectionHeading = headingTextFromLabelledBy(section);
  if (sectionHeading) return sectionHeading;
  return headingTextFromLabelledBy(linkEl.closest("[aria-labelledby]"));
}

function fallbackViewOriginLabel(view: ArrivalView, access?: WorkspaceAccess): string {
  if (view === "overview") {
    return access?.role === "operator" ? t("nav.home") : t("nav.overview");
  }
  const override = ORIGIN_VIEW_LABELS[view];
  if (override) return override;
  if (Object.hasOwn(views, view)) {
    return views[view as ViewKey].label;
  }
  return view;
}

/**
 * Derives the human label shown in the arrival back link:
 * 1. Explicit `[data-oc-origin]` ancestor (e.g. `<OriginScope>` inside portaled peeks).
 * 2. On Home (`overview`), the nearest enclosing labelled region/section heading -> `"Home · <Heading>"`.
 * 3. The human label for the current area/view, followed by the record's title on a record page
 *    -> `"Controls · <Control title>"`.
 */
export function deriveOriginLabel(
  linkEl: Element | null | undefined,
  currentView: ArrivalView,
  access?: WorkspaceAccess,
): string {
  const explicit = linkEl?.closest("[data-oc-origin]")?.getAttribute("data-oc-origin")?.trim();
  if (explicit) return explicit;

  if (currentView === "overview") {
    const homeLabel = access?.role === "operator" ? t("nav.home") : t("nav.overview");
    const heading = enclosingRegionHeading(linkEl);
    if (heading && heading.toLowerCase() !== homeLabel.toLowerCase()) {
      return t("nav.context", { area: homeLabel, page: heading });
    }
    return homeLabel;
  }

  const viewLabel = fallbackViewOriginLabel(currentView, access);
  const recordTitle = headingTextFromLabelledBy(
    linkEl?.closest(RECORD_PAGE) ?? (typeof document === "undefined" ? null : document.querySelector(RECORD_PAGE)),
  );
  const repeats = [viewLabel, viewLabel.split(" · ").at(-1)].some((label) => label?.toLowerCase() === recordTitle?.toLowerCase());
  return recordTitle && !repeats ? t("nav.context", { area: viewLabel, page: recordTitle }) : viewLabel;
}

function isNavAreaKey(value: unknown): value is NavAreaKey {
  return typeof value === "string" && NAV_AREA_KEYS.has(value);
}

function isValidScrollPosition(value: unknown): value is SavedScrollPosition {
  return (
    isRecord(value)
    && typeof value.shellTop === "number" && Number.isFinite(value.shellTop)
    && typeof value.shellLeft === "number" && Number.isFinite(value.shellLeft)
    && typeof value.pageTop === "number" && Number.isFinite(value.pageTop)
    && typeof value.pageLeft === "number" && Number.isFinite(value.pageLeft)
    && typeof value.windowX === "number" && Number.isFinite(value.windowX)
    && typeof value.windowY === "number" && Number.isFinite(value.windowY)
  );
}

/** True when a history state object currently carries an `ocArrivalOrigin` property. */
export function hasArrivalOriginState(state: unknown): boolean {
  return isRecord(state) && ARRIVAL_ORIGIN_STATE_KEY in state;
}

/**
 * Decodes validated cross-area arrival metadata from a history state object, or `null` when absent,
 * invalid, or scoped to a different workspace/member/role session.
 */
export function readArrivalOrigin(state: unknown, expectedSessionScope?: string): ArrivalOrigin | null {
  if (!isRecord(state) || expectedSessionScope === undefined) return null;
  const raw = state[ARRIVAL_ORIGIN_STATE_KEY];
  if (!isRecord(raw)) return null;
  const { label, href, area, sessionScope, scroll, depth } = raw;
  if (
    typeof label !== "string"
    || label.trim().length === 0
    || typeof href !== "string"
    || !href.startsWith("/")
    || href.startsWith("//")
    || !isNavAreaKey(area)
    || typeof sessionScope !== "string"
    || sessionScope.length === 0
    || sessionScope !== expectedSessionScope
    || !isValidScrollPosition(scroll)
    || typeof depth !== "number"
    || !Number.isSafeInteger(depth)
    || depth !== 1
  ) {
    return null;
  }
  return {
    label,
    href,
    area,
    sessionScope,
    scroll: {
      shellTop: scroll.shellTop,
      shellLeft: scroll.shellLeft,
      pageTop: scroll.pageTop,
      pageLeft: scroll.pageLeft,
      windowX: scroll.windowX,
      windowY: scroll.windowY,
    },
    depth,
  };
}

/** True when two decoded arrival origins carry identical fields and scroll coordinates. */
export function sameArrivalOrigin(a: ArrivalOrigin | null, b: ArrivalOrigin | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.label === b.label
    && a.href === b.href
    && a.area === b.area
    && a.sessionScope === b.sessionScope
    && a.depth === b.depth
    && a.scroll.shellTop === b.scroll.shellTop
    && a.scroll.shellLeft === b.scroll.shellLeft
    && a.scroll.pageTop === b.scroll.pageTop
    && a.scroll.pageLeft === b.scroll.pageLeft
    && a.scroll.windowX === b.scroll.windowX
    && a.scroll.windowY === b.scroll.windowY
  );
}

/** Returns a new history state carrying `ocArrivalOrigin`, preserving all existing router/peek fields. */
export function stampArrivalOrigin(state: unknown, origin: ArrivalOrigin): Record<string, unknown> {
  return isRecord(state)
    ? { ...state, [ARRIVAL_ORIGIN_STATE_KEY]: origin }
    : { [ARRIVAL_ORIGIN_STATE_KEY]: origin };
}

/** Returns a new history state without `ocArrivalOrigin`, preserving all existing router/peek fields. */
export function clearArrivalOrigin(state: unknown): Record<string, unknown> {
  if (!isRecord(state)) return {};
  if (!(ARRIVAL_ORIGIN_STATE_KEY in state)) return { ...state };
  const next: Record<string, unknown> = { ...state };
  delete next[ARRIVAL_ORIGIN_STATE_KEY];
  return next;
}

/** Stamps or clears `ocArrivalOrigin` on `window.history.state`, preserving TanStack Router and peek fields. */
export function writeArrivalOriginToHistory(origin: ArrivalOrigin | null): void {
  if (typeof window === "undefined") return;
  const current: unknown = window.history.state;
  if (origin === null) {
    if (!hasArrivalOriginState(current)) return;
    const next = clearArrivalOrigin(current);
    const url = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    window.history.replaceState(next, "", url);
    return;
  }
  const existing = readArrivalOrigin(current, origin.sessionScope);
  if (sameArrivalOrigin(existing, origin)) return;
  const next = stampArrivalOrigin(current, origin);
  const url = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  window.history.replaceState(next, "", url);
}

/** Removes any `ocArrivalOrigin` entry from `window.history.state` when present. */
export function scrubHistoryArrivalOrigin(): void {
  if (typeof window === "undefined") return;
  if (!hasArrivalOriginState(window.history.state)) return;
  writeArrivalOriginToHistory(null);
}
