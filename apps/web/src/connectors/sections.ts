import { connectorText } from "./connectorText";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import type { ConnectorProvider } from "./transport";

export type ConnectorTabView = "connectors" | "connector-coverage" | "assets";

/** A tab of the Connectors row: one of its views or, for a member without the list, the link to Prowler's page. */
export type ConnectorOverviewItem = { view: ConnectorTabView | "prowler-scans"; label: string };

export const CONNECTOR_OVERVIEW_ITEMS: readonly { view: ConnectorTabView; label: string }[] = [
  { view: "connectors", get label() { return connectorText("connectors.allConnectors"); } },
  { view: "connector-coverage", get label() { return connectorText("connectors.connectorCoverage"); } },
  { view: "assets", get label() { return connectorText("connectors.assets"); } },
];

/**
 * Connectors whose row and catalogue card on Connectors open the Connect form in place: the ones that were added before
 * they had a page. Each has its page too, where the same form is offered.
 */
const ROW_CONNECT_PROVIDERS = ["sophos_central", "snowflake", "tenable_vm", "qualys_vmdr", "fleet", "sentry", "notion", "confluence", "zendesk"] as const satisfies readonly ConnectorProvider[];
export type RowConnectProvider = (typeof ROW_CONNECT_PROVIDERS)[number];

/** True for a connector whose row on Connectors carries its Connect. */
export function connectsFromRow(provider: ConnectorProvider): provider is RowConnectProvider {
  return (ROW_CONNECT_PROVIDERS as readonly ConnectorProvider[]).includes(provider);
}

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
  fleet: "fleet",
  personio: "personio",
  auth0: "auth0",
  tailscale: "tailscale",
  sentinelone: "sentinelone",
  sentry: "sentry",
  notion: "notion",
  confluence: "confluence",
  zendesk: "zendesk",
  sophos_central: "sophos-central",
  snowflake: "snowflake",
  tenable_vm: "tenable-vm",
  qualys_vmdr: "qualys-vmdr",
  people_joins: "people-joins",
} as const satisfies Record<ConnectorProvider, WorkspaceView>;

export type ConnectorProviderView = (typeof PROVIDER_VIEW)[ConnectorProvider];
/** Prowler's page lists the scan reports imported from files; it is a connector's page, not a tab of the area. */
export const FILE_IMPORT_VIEW = "prowler-scans" satisfies WorkspaceView;
/** Task sync writes owners and completion to a tracker and takes Slack commands: a page of the area, with no evidence of its own. */
export const TASK_SYNC_VIEW = "task-sync" satisfies WorkspaceView;
export type ConnectorAreaView = ConnectorTabView | ConnectorProviderView | typeof FILE_IMPORT_VIEW | typeof TASK_SYNC_VIEW;

export const VIEW_TO_PROVIDER = new Map<string, ConnectorProvider>(
  (Object.entries(PROVIDER_VIEW) as [ConnectorProvider, ConnectorProviderView][]).map(([provider, view]) => [
    view,
    provider,
  ]),
);

export const CONNECTOR_TAB_VIEWS: ReadonlySet<string> = new Set<ConnectorTabView>([
  "connectors",
  "connector-coverage",
  "assets",
]);

export const CONNECTOR_AREA_TAB_ORDER: readonly ConnectorTabView[] = [
  "connectors",
  "connector-coverage",
  "assets",
];

export const PROWLER_RECORD_PATH = /\/prowler-scans\/[^/]+/;
export const ASSET_RECORD_PATH = /\/connectors\/assets\/[^/]+/;

export function isConnectorAreaView(view: WorkspaceView | undefined): view is ConnectorAreaView {
  return view !== undefined && (CONNECTOR_TAB_VIEWS.has(view) || VIEW_TO_PROVIDER.has(view) || view === FILE_IMPORT_VIEW || view === TASK_SYNC_VIEW);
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

/** True on one asset's record page, which keeps its own title and none of the area's tabs. */
export function isAssetRecordPath(view: ConnectorAreaView, locationHref: string): boolean {
  const pathname = locationHref.split(/[?#]/, 1)[0] ?? "";
  return view === "assets" && ASSET_RECORD_PATH.test(pathname);
}

/** The title of the Connectors page while its views are tabs under it; a connector's page or a scan record keeps its own. */
export function connectorsAreaTitle(view: ConnectorAreaView, access: WorkspaceAccess | undefined, locationHref: string): string | undefined {
  return CONNECTOR_TAB_VIEWS.has(view) && !isProwlerRecordPath(view, locationHref) && !isAssetRecordPath(view, locationHref)
    && visibleConnectorOverviewItems(access).length > 1
    ? connectorText("connectors.connectors")
    : undefined;
}

/**
 * The member's Connectors tabs. Prowler's page is reached from its row on All connectors; a member who may open that
 * page and not the list (program management without workspace administration) keeps a Prowler tab as their way in.
 */
export function visibleConnectorOverviewItems(
  access: WorkspaceAccess | undefined,
): readonly ConnectorOverviewItem[] {
  if (!access) return [];
  const items: ConnectorOverviewItem[] = CONNECTOR_OVERVIEW_ITEMS.filter((item) => !isRoleRestricted(access, item.view));
  if (isRoleRestricted(access, "connectors") && !isRoleRestricted(access, FILE_IMPORT_VIEW)) {
    items.push({ view: FILE_IMPORT_VIEW, label: connectorText("connectors.prowler") });
  }
  return items;
}
