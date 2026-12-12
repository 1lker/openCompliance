import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { emailDomainKeys } from "../email-domains/queries";
import { emailDomainsHealth } from "../email-domains/text";
import { loadEmailDomains, type EmailDomains } from "../email-domains/transport";
import { googleCloudKeys } from "../google-cloud/queries";
import { readConnection as readGoogleCloudConnection, type GoogleCloudConnection } from "../google-cloud/transport";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { slackConnectionKeys } from "../slack-connection/queries";
import { readSlackConnection, type SlackConnection } from "../slack-connection/transport";
import { InnerNavLayout, type InnerNavGroup } from "../ui/layout/InnerNavLayout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { useReportInnerSidebar } from "../ui/layout/RailInnerSidebarContext";
import { Mark } from "../ui/marks/Mark";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { WorkspaceView } from "../workspace-session/types";
import { providerDisplay } from "./providerDisplay";
import {
  isInventoryProvider,
  loadInventory,
  subscribeConnectorUpdated,
  subscribeInventory,
  subscribeInventoryChanged,
  subscribeInventoryNeeded,
  type Connector,
  type ConnectorProvider,
} from "./transport";

export type ConnectorTabView = "connectors" | "connector-coverage" | "prowler-scans";

const CONNECTOR_OVERVIEW_ITEMS: readonly { view: ConnectorTabView; label: string }[] = [
  { view: "connectors", label: "All connectors" },
  { view: "connector-coverage", label: "Connector coverage" },
  { view: "prowler-scans", label: "Prowler scans" },
];

/** Connectors that have no standalone screen (reached via Connectors, Connector coverage, or Tests). */
type ScreenlessConnectorProvider = "people_joins";
type ScreenConnectorProvider = Exclude<ConnectorProvider, ScreenlessConnectorProvider>;

const PROVIDER_VIEW = {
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

function hasStandaloneScreen(provider: ConnectorProvider): provider is ScreenConnectorProvider {
  return Object.hasOwn(PROVIDER_VIEW, provider) && providerDisplay[provider].setup.href !== null;
}

const SCREEN_PROVIDER_ORDER: readonly ScreenConnectorProvider[] = (
  Object.keys(providerDisplay) as ConnectorProvider[]
).filter(hasStandaloneScreen);

const VIEW_TO_PROVIDER = new Map<string, ScreenConnectorProvider>(
  (Object.entries(PROVIDER_VIEW) as [ScreenConnectorProvider, ConnectorProviderView][]).map(([provider, view]) => [
    view,
    provider,
  ]),
);

const CONNECTOR_TAB_VIEWS: ReadonlySet<string> = new Set<ConnectorTabView>([
  "connectors",
  "connector-coverage",
  "prowler-scans",
]);

const CONNECTOR_AREA_TAB_ORDER: readonly ConnectorTabView[] = [
  "connectors",
  "connector-coverage",
  "prowler-scans",
];

const SHELL_STALE_TIME_MS = 60_000;
const PROWLER_RECORD_PATH = /\/prowler-scans\/[^/]+/;

function upsertConnector(items: readonly Connector[], updated: Connector): Connector[] {
  const index = items.findIndex((item) => item.provider === updated.provider);
  if (index < 0) return [...items, updated];
  const next = [...items];
  next[index] = updated;
  return next;
}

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

/** True when this desktop Connectors route renders the multi-item Connectors inner sidebar. */
export function connectorsRouteShowsInnerSidebar(
  view: ConnectorAreaView,
  locationHref: string,
  access: WorkspaceAccess | undefined,
): boolean {
  if (!access || isRoleRestricted(access, view)) return false;
  const pathname = locationHref.split(/[?#]/, 1)[0] ?? "";
  if (view === "prowler-scans" && PROWLER_RECORD_PATH.test(pathname)) return false;
  return CONNECTOR_OVERVIEW_ITEMS.filter((item) => !isRoleRestricted(access, item.view)).length > 1;
}

/**
 * Area host for Connectors, Connector coverage, Prowler scans, and all 36 individual connector screens (Decision 7, IAN-731).
 * - Renders the Connectors inner sidebar (`All connectors`, `Connector coverage`, `Prowler scans` filtered by role
 *   access, plus only the connected standalone-screen providers under `Connections` for workspace administrators)
 *   without a duplicate tab bar, and supplies Evidence-down breadcrumbs via `PageHostProvider`. A connector page that
 *   is not connected keeps the three views and lists no entry of its own.
 * - Limited-role / demo mode issues zero inventory or individual-connector API calls while still showing allowed
 *   overview items when `>= 2` are permitted (`InnerNavLayout` omits both sidebar and compact picker when `<= 1`).
 * - Omits the inner sidebar on Prowler scan record pages (`/connectors/prowler-scans/:id`).
 */
export default function ConnectorsShell({
  view,
  children,
}: {
  view: ConnectorAreaView;
  children: ReactNode;
}): ReactNode {
  const queryClient = useQueryClient();
  const { access, locationHref, onNavigateSearch } = useWorkspaceRoute();
  const canReadConnectors = Boolean(access && access.workspaceId !== "demo" && !isRoleRestricted(access, "connectors"));
  const scopeKey = useMemo(
    () => (access ? sessionScopeKey(access) : (["signed-out"] as const)),
    [access],
  );
  const scopeString = scopeKey.join(":");
  const inventoryQueryKey = useMemo(
    () => ["connectors-shell-inventory", ...scopeKey] as const,
    [scopeKey],
  );
  const [syncedInventory, setSyncedInventory] = useState<{ scope: string; items: Connector[] } | null>(null);
  const [inventoryFallbackScope, setInventoryFallbackScope] = useState<string | null>(null);

  // Sync live inventory reads and single-connector updates from screens that fetch or mutate
  // `/api/connectors/inventory` themselves (`/connectors`, `/github`, `/google-workspace`) so we
  // never issue duplicate network requests. Keeping synced items in session-scoped React state
  // ensures `useQuerySessionScope`'s `removeQueries({ type: "inactive" })` cannot wipe them.
  useLayoutEffect(() => {
    if (!canReadConnectors || !access) return;
    const stopInventory = subscribeInventory(access, (items) => {
      setSyncedInventory({ scope: scopeString, items });
      queryClient.setQueryData<Connector[]>(inventoryQueryKey, items);
    });
    const stopConnectorUpdate = subscribeConnectorUpdated(access, (updated) => {
      setSyncedInventory((current) => {
        const base =
          current && current.scope === scopeString
            ? current.items
            : queryClient.getQueryData<Connector[]>(inventoryQueryKey);
        if (!base) return current;
        return { scope: scopeString, items: upsertConnector(base, updated) };
      });
      queryClient.setQueryData<Connector[]>(inventoryQueryKey, (current) =>
        current ? upsertConnector(current, updated) : current,
      );
    });
    const stopInventoryChanged = subscribeInventoryChanged(access, () => {
      setSyncedInventory(null);
      void queryClient.invalidateQueries({ queryKey: inventoryQueryKey, exact: true });
    });
    return () => {
      stopInventory();
      stopConnectorUpdate();
      stopInventoryChanged();
    };
  }, [access, canReadConnectors, inventoryQueryKey, queryClient, scopeString]);

  // `/github` only reads `/api/connectors/inventory` when GitHub is configured; when it reports
  // `configured: false`, fall back to `inventoryQuery` so other connected providers still appear.
  useLayoutEffect(() => {
    if (view !== "github" || !canReadConnectors || !access) {
      setInventoryFallbackScope(null);
      return;
    }
    return subscribeInventoryNeeded(access, () => {
      setInventoryFallbackScope(scopeString);
    });
  }, [access, canReadConnectors, scopeString, view]);

  const inventoryQuery = useQuery<Connector[]>({
    queryKey: inventoryQueryKey,
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve([]);
      return loadInventory(access, withRequestTimeout(signal));
    },
    enabled:
      canReadConnectors
      && view !== "connectors"
      && view !== "google-workspace"
      && (view !== "github" || inventoryFallbackScope === scopeString),
    retry: false,
    staleTime: SHELL_STALE_TIME_MS,
    meta: { shellBackground: true },
  });

  // Passively observe own-read provider caches populated by Connectors or each provider's own screen
  // so we never issue duplicate requests on `/connectors`, `/google-cloud`, `/slack`, or `/email-domains`.
  const cachedGoogleCloud = useQuery<GoogleCloudConnection | null>({
    queryKey: access ? googleCloudKeys.connection(access) : (["connectors-shell-noop", "google-cloud"] as const),
    queryFn: access
      ? ({ signal }) => readGoogleCloudConnection(access, signal)
      : () => Promise.resolve(null),
    enabled: false,
  });
  const cachedSlack = useQuery<SlackConnection | null>({
    queryKey: access ? slackConnectionKeys.connection(access) : (["connectors-shell-noop", "slack"] as const),
    queryFn: access
      ? ({ signal }) => readSlackConnection(signal)
      : () => Promise.resolve(null),
    enabled: false,
  });
  const cachedEmailDomains = useQuery<EmailDomains | null>({
    queryKey: access ? emailDomainKeys.list(access) : (["connectors-shell-noop", "email-domains"] as const),
    queryFn: access
      ? ({ signal }) => loadEmailDomains(access, withRequestTimeout(signal))
      : () => Promise.resolve(null),
    enabled: false,
  });

  const bgGoogleCloud = useQuery<GoogleCloudConnection | null>({
    queryKey: ["connectors-shell-google-cloud", ...scopeKey],
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve(null);
      return readGoogleCloudConnection(access, signal);
    },
    enabled: canReadConnectors && view !== "google-cloud" && view !== "connectors" && cachedGoogleCloud.data == null,
    retry: false,
    staleTime: SHELL_STALE_TIME_MS,
    meta: { shellBackground: true },
  });

  const bgSlack = useQuery<SlackConnection | null>({
    queryKey: ["connectors-shell-slack", ...scopeKey],
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve(null);
      return readSlackConnection(signal);
    },
    enabled: canReadConnectors && view !== "slack" && view !== "connectors" && cachedSlack.data == null,
    retry: false,
    staleTime: SHELL_STALE_TIME_MS,
    meta: { shellBackground: true },
  });

  const bgEmailDomains = useQuery<EmailDomains | null>({
    queryKey: ["connectors-shell-email-domains", ...scopeKey],
    queryFn: ({ signal }) => {
      if (!access) return Promise.resolve(null);
      return loadEmailDomains(access, withRequestTimeout(signal));
    },
    enabled: canReadConnectors && view !== "email-domains" && view !== "connectors" && cachedEmailDomains.data == null,
    retry: false,
    staleTime: SHELL_STALE_TIME_MS,
    meta: { shellBackground: true },
  });

  const googleCloudData = cachedGoogleCloud.data ?? bgGoogleCloud.data ?? null;
  const slackData = cachedSlack.data ?? bgSlack.data ?? null;
  const emailDomainsData = cachedEmailDomains.data ?? bgEmailDomains.data ?? null;

  const activeProvider = VIEW_TO_PROVIDER.get(view);
  const activeInnerId = activeProvider ?? view;
  const pathname = locationHref.split(/[?#]/, 1)[0] ?? "";
  const isProwlerRecord = view === "prowler-scans" && PROWLER_RECORD_PATH.test(pathname);
  useReportInnerSidebar(isProwlerRecord ? false : undefined);

  const allowedOverview = useMemo(
    () => (access ? CONNECTOR_OVERVIEW_ITEMS.filter((item) => !isRoleRestricted(access, item.view)) : []),
    [access],
  );

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(() => {
    const firstAllowedHref = firstAllowedConnectorsAreaHref(access);
    const connectorsParentHref =
      firstAllowedHref && firstAllowedHref !== workspaceHref(view)
        ? firstAllowedHref
        : undefined;

    if (view === "connectors") {
      return [{ label: "Evidence" }, { label: "Connectors" }];
    }
    if (view === "connector-coverage") {
      return [
        { label: "Evidence" },
        { label: "Connectors", href: connectorsParentHref },
        { label: "Connector coverage" },
      ];
    }
    if (view === "prowler-scans") {
      if (isProwlerRecord) {
        return [
          { label: "Evidence" },
          { label: "Connectors", href: connectorsParentHref },
          { label: "Prowler scans", href: workspaceHref("prowler-scans") },
        ];
      }
      return [
        { label: "Evidence" },
        { label: "Connectors", href: connectorsParentHref },
        { label: "Prowler scans" },
      ];
    }
    const provider = VIEW_TO_PROVIDER.get(view);
    const providerLabel = provider ? providerDisplay[provider].label : view;
    return [
      { label: "Evidence" },
      { label: "Connectors", href: connectorsParentHref ?? workspaceHref("connectors") },
      { label: providerLabel },
    ];
  }, [access, isProwlerRecord, view]);

  const effectiveInventory =
    (syncedInventory && syncedInventory.scope === scopeString ? syncedInventory.items : undefined)
    ?? inventoryQuery.data;

  const connectedProviders = useMemo<readonly ScreenConnectorProvider[]>(() => {
    if (!canReadConnectors) return [];
    const inventoryByProvider = new Map<ConnectorProvider, Connector>();
    for (const item of effectiveInventory ?? []) {
      inventoryByProvider.set(item.provider, item);
    }

    return SCREEN_PROVIDER_ORDER.filter((provider) => {
      if (isInventoryProvider(provider)) {
        return inventoryByProvider.get(provider)?.collection === "connected";
      }
      switch (provider) {
        case "google_cloud":
          return Boolean(googleCloudData && googleCloudData.configured && googleCloudData.health !== "not_configured");
        case "slack":
          return Boolean(slackData && slackData.configured && slackData.health !== "not_configured");
        case "email_domain":
          return Boolean(emailDomainsData && emailDomainsHealth(emailDomainsData) !== "not_configured");
      }
    });
  }, [canReadConnectors, effectiveInventory, emailDomainsData, googleCloudData, slackData]);

  const groups = useMemo<readonly InnerNavGroup[]>(() => {
    const result: InnerNavGroup[] = [];

    if (allowedOverview.length > 0) {
      result.push({
        id: "overview",
        items: allowedOverview.map((item) => ({
          id: item.view,
          label: item.label,
          href: workspaceHref(item.view),
        })),
      });
    }

    if (canReadConnectors) {
      const connectionItems = connectedProviders.flatMap((provider) => {
        const display = providerDisplay[provider];
        if (display.setup.href === null) return [];
        return [
          {
            id: provider,
            label: display.label,
            href: display.setup.href,
            startContent: <Mark kind="connector" id={provider} inline>{null}</Mark>,
          },
        ];
      });

      if (connectionItems.length > 0) {
        result.push({
          id: "connections",
          title: "Connections",
          items: connectionItems,
        });
      }
    }

    return result;
  }, [allowedOverview, canReadConnectors, connectedProviders]);

  // Below 1024 px a connector's page offers the picker only while another connector is connected.
  const hasConnectedSibling =
    activeProvider === undefined || connectedProviders.some((provider) => provider !== activeProvider);

  const selectInner = useCallback(
    (id: string) => {
      if (CONNECTOR_TAB_VIEWS.has(id)) {
        onNavigateSearch(`?view=${id}`);
        return;
      }
      if (Object.hasOwn(PROVIDER_VIEW, id)) {
        const targetView = PROVIDER_VIEW[id as ScreenConnectorProvider];
        onNavigateSearch(`?view=${targetView}`);
      }
    },
    [onNavigateSearch],
  );

  return (
    <PageHostProvider areaBreadcrumbs={areaBreadcrumbs}>
      {isProwlerRecord ? (
        children
      ) : (
        <InnerNavLayout
          label="Connectors navigation"
          heading="Connectors"
          groups={groups}
          activeId={activeInnerId}
          onSelect={selectInner}
          hideCompactPicker={!hasConnectedSibling}
          hideCompactPickerLabel
        >
          {children}
        </InnerNavLayout>
      )}
    </PageHostProvider>
  );
}
