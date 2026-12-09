import type { WorkspaceAccess } from "../api";
import type { SavedScrollPosition } from "../routes/scrollRestoration";
import { isRecord } from "../shared/decoders";
import { views, type ViewKey } from "../workspace-nav";
import type { WorkspaceView } from "../workspace-session/types";

/** Top-level navigation areas matching the canonical outer rail (IAN-601). */
export type NavAreaKey =
  | "my-work"
  | "home"
  | "evidence"
  | "tests"
  | "connectors"
  | "vulnerabilities"
  | "controls"
  | "frameworks"
  | "policies"
  | "assigned-policies"
  | "risk-register"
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
  originEntryKey: string;
  scroll: SavedScrollPosition;
  /** Incremented on in-destination pushed sub-navigations; when 1, Back unwinds directly. */
  depth: number;
};

export const ARRIVAL_ORIGIN_STATE_KEY = "ocArrivalOrigin";

const NAV_AREA_KEYS: ReadonlySet<string> = new Set<NavAreaKey>([
  "my-work",
  "home",
  "evidence",
  "tests",
  "connectors",
  "vulnerabilities",
  "controls",
  "frameworks",
  "policies",
  "assigned-policies",
  "risk-register",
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
  evidence: "evidence",
  tests: "tests",
  vulnerabilities: "vulnerabilities",
  connectors: "connectors",
  "connector-coverage": "connectors",
  "prowler-scans": "connectors",
  github: "connectors",
  "google-workspace": "connectors",
  "google-cloud": "connectors",
  slack: "connectors",
  "email-domains": "connectors",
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
  heroku: "connectors",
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
  controls: "controls",
  frameworks: "frameworks",
  "iso27001-isms": "frameworks",
  "applicability-statements": "frameworks",
  policies: "policies",
  "assigned-policies": "assigned-policies",
  "risk-register": "risk-register",
  vendors: "vendors",
  incidents: "incidents",
  changes: "changes",
  privacy: "privacy",
  "data-subject-requests": "privacy",
  "processing-activities": "privacy",
  audits: "audits",
  engagements: "audits",
  "internal-audits": "audits",
  findings: "audits",
  "trust-center": "trust-center",
  settings: "settings",
  "setup-check": "settings",
  members: "settings",
  "api-tokens": "settings",
  notifications: "settings",
  "program-scope": "settings",
  "evidence-retention": "settings",
  activity: "settings",
  migrations: "settings",
};

const ORIGIN_VIEW_LABELS: Partial<Record<ArrivalView, string>> = {
  settings: "Settings",
  "setup-check": "Settings · Workspace",
  members: "Settings · Members",
  "api-tokens": "Settings · API tokens",
  notifications: "Settings · Notifications",
  "program-scope": "Settings · Program scope",
  "evidence-retention": "Settings · Evidence retention",
  activity: "Settings · Activity log",
  migrations: "Settings · Import",
  privacy: "Privacy",
  audits: "Audits",
  "risk-register": "Risks",
  github: "GitHub",
  "iso27001-isms": "ISO/IEC 27001",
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
    return access?.role === "operator" ? "Home" : "Overview";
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
 * 3. Fallback human label for the current area/view.
 */
export function deriveOriginLabel(
  linkEl: Element | null | undefined,
  currentView: ArrivalView,
  access?: WorkspaceAccess,
): string {
  const explicit = linkEl?.closest("[data-oc-origin]")?.getAttribute("data-oc-origin")?.trim();
  if (explicit) return explicit;

  if (currentView === "overview") {
    const homeLabel = access?.role === "operator" ? "Home" : "Overview";
    const heading = enclosingRegionHeading(linkEl);
    if (heading && heading.toLowerCase() !== homeLabel.toLowerCase()) {
      return `${homeLabel} · ${heading}`;
    }
    return homeLabel;
  }

  return fallbackViewOriginLabel(currentView, access);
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

/** Decodes validated cross-area arrival metadata from a history state object, or `null` when absent/invalid. */
export function readArrivalOrigin(state: unknown): ArrivalOrigin | null {
  if (!isRecord(state)) return null;
  const raw = state[ARRIVAL_ORIGIN_STATE_KEY];
  if (!isRecord(raw)) return null;
  const { label, href, area, originEntryKey, scroll, depth } = raw;
  if (
    typeof label !== "string"
    || label.trim().length === 0
    || typeof href !== "string"
    || !href.startsWith("/")
    || href.startsWith("//")
    || !isNavAreaKey(area)
    || typeof originEntryKey !== "string"
    || originEntryKey.length === 0
    || !isValidScrollPosition(scroll)
    || typeof depth !== "number"
    || !Number.isSafeInteger(depth)
    || depth < 1
  ) {
    return null;
  }
  return {
    label,
    href,
    area,
    originEntryKey,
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
