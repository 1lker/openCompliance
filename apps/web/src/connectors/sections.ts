import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import type { ConnectorProvider } from "./transport";

export type ConnectorTabView = "connectors" | "connector-coverage" | "prowler-scans";

export const CONNECTOR_OVERVIEW_ITEMS: readonly { view: ConnectorTabView; label: string }[] = [
  { view: "connectors", label: "All connectors" },
  { view: "connector-coverage", label: "Connector coverage" },
  { view: "prowler-scans", label: "Prowler scans" },
];

/** Connectors that have no standalone screen (reached via Connectors, Connector coverage, or Tests). */
export type ScreenlessConnectorProvider = "people_joins" | "sophos_central" | "snowflake";
export type ScreenConnectorProvider = Exclude<ConnectorProvider, ScreenlessConnectorProvider>;

export const PROVIDER_VIEW = {
  github: "github",
  google_workspace: "google-workspace",
  google_cloud: "google-cloud",
  slack: "slack",
  email_domain: "email-domains",
  azure: "azure",
  aws: "aws",
  entra: "entra",
  okta: "okta",
  rippling: "rippling",
  jumpcloud: "jumpcloud",
  supabase: "supabase",
  vercel: "vercel",
  cloudflare: "cloudflare",
  netlify: "netlify",
  heroku: "heroku",
  render: "render",
  digitalocean: "digitalocean",
  mongodb_atlas: "mongodb-atlas",
  intune: "intune",
  jamf_pro: "jamf-pro",
  kandji: "kandji",
  azure_devops: "azure-devops",
  bitbucket: "bitbucket",
  gitlab: "gitlab",
  crowdstrike_falcon: "crowdstrike-falcon",
  microsoft_defender_endpoint: "microsoft-defender-endpoint",
  datadog: "datadog",
  knowbe4: "knowbe4",
  onepassword: "onepassword",
  pagerduty: "pagerduty",
  bamboohr: "bamboohr",
  deel: "deel",
  jira: "jira",
  linear: "linear",
  snyk: "snyk",
} as const satisfies Record<ScreenConnectorProvider, WorkspaceView>;

export type ConnectorProviderView = (typeof PROVIDER_VIEW)[ScreenConnectorProvider];
export type ConnectorAreaView = ConnectorTabView | ConnectorProviderView;

export const VIEW_TO_PROVIDER = new Map<string, ScreenConnectorProvider>(
  (Object.entries(PROVIDER_VIEW) as [ScreenConnectorProvider, ConnectorProviderView][]).map(([provider, view]) => [
    view,
    provider,
  ]),
);

export const CONNECTOR_TAB_VIEWS: ReadonlySet<string> = new Set<ConnectorTabView>([
  "connectors",
  "connector-coverage",
  "prowler-scans",
]);

export const CONNECTOR_AREA_TAB_ORDER: readonly ConnectorTabView[] = [
  "connectors",
  "connector-coverage",
  "prowler-scans",
];

export const PROWLER_RECORD_PATH = /\/prowler-scans\/[^/]+/;

export function isConnectorAreaView(view: WorkspaceView | undefined): view is ConnectorAreaView {
  return view !== undefined && (CONNECTOR_TAB_VIEWS.has(view) || VIEW_TO_PROVIDER.has(view));
}

export function firstAllowedConnectorsAreaView(access: WorkspaceAccess | undefined): ConnectorTabView | undefined {
  if (!access) return undefined;
  return CONNECTOR_AREA_TAB_ORDER.find((candidate) => !isRoleRestricted(access, candidate));
}

export function firstAllowedConnectorsAreaHref(access: WorkspaceAccess | undefined): string | undefined {
  const first = firstAllowedConnectorsAreaView(access);
  return first ? workspaceHref(first) : undefined;
}

export function isProwlerRecordPath(view: ConnectorAreaView, locationHref: string): boolean {
  const pathname = locationHref.split(/[?#]/, 1)[0] ?? "";
  return view === "prowler-scans" && PROWLER_RECORD_PATH.test(pathname);
}

export function visibleConnectorOverviewItems(
  access: WorkspaceAccess | undefined,
): readonly { view: ConnectorTabView; label: string }[] {
  return access ? CONNECTOR_OVERVIEW_ITEMS.filter((item) => !isRoleRestricted(access, item.view)) : [];
}

/** True when this desktop Connectors route renders the multi-item Connectors inner sidebar. */
export function connectorsRouteShowsInnerSidebar(
  view: ConnectorAreaView,
  locationHref: string,
  access: WorkspaceAccess | undefined,
): boolean {
  if (!access || isRoleRestricted(access, view)) return false;
  if (isProwlerRecordPath(view, locationHref)) return false;
  return visibleConnectorOverviewItems(access).length > 1;
}
