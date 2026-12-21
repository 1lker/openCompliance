import { useTranslation } from "react-i18next";
import { useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { AreaNav, ViewTabs, type AreaNavItem } from "../ui/layout";
import { PageHostProvider, type BreadcrumbSegment } from "../ui/layout/PageHostContext";
import { SearchFacetsSkeleton } from "../ui/states/PageSkeleton";
import { providerDisplay } from "./providerDisplay";
import {
  connectorsAreaTitle,
  CONNECTOR_TAB_VIEWS,
  firstAllowedConnectorsAreaHref,
  isAssetRecordPath,
  isProwlerRecordPath,
  VIEW_TO_PROVIDER,
  visibleConnectorOverviewItems,
  type ConnectorAreaView,
  type ConnectorTabView,
} from "./sections";

export {
  connectorsAreaTitle,
  firstAllowedConnectorsAreaHref,
  firstAllowedConnectorsAreaView,
  isConnectorAreaView,
  type ConnectorAreaView,
  type ConnectorProviderView,
  type ConnectorTabView,
} from "./sections";

/** The member's Connectors views as tab links, each at the address it always had. */
function connectorsTabs(access: WorkspaceAccess | undefined): readonly AreaNavItem[] {
  return visibleConnectorOverviewItems(access).map((item) => ({ id: item.view, label: item.label, href: workspaceHref(item.view) }));
}

function ConnectorsViewTabs({ view, end }: { view: ConnectorTabView; end?: ReactNode }) {
  const { t } = useTranslation("evidence-connectors");
  const { access } = useWorkspaceRoute();
  const tabs = connectorsTabs(access);
  return <ViewTabs label={t("connectors.connectorsSections")} tabs={tabs} currentId={view} end={end} />;
}

/**
 * The Connectors tabs row of a view page (tabs.md, toolbar.md): the member's views as plain text tabs, with the open
 * view's own filters, facts or quiet links at the right end of the same row. A member who may open one view gets no
 * tabs and the row holds only `end`; with neither there is no row. View pages pass it to a nested `PageHostProvider`
 * as `areaTabs`.
 */
export function connectorsViewTabs(access: WorkspaceAccess, view: ConnectorTabView, end: ReactNode): ReactNode {
  const hasEnd = end !== undefined && end !== null && end !== false;
  if (visibleConnectorOverviewItems(access).length < 2 && !hasEnd) return undefined;
  return <ConnectorsViewTabs view={view} end={hasEnd ? end : undefined} />;
}

/** The route can still be matching, so the normal section host may not have mounted yet. */
export function PendingConnectorsFrame({ view, children }: { view: ConnectorTabView; children: ReactNode }) {
  const { access, locationHref, search, roleRestricted } = useWorkspaceRoute();
  const title = connectorsAreaTitle(view, access, locationHref);
  if (!access || !title || roleRestricted) return children;
  const adding = view === "connectors" && new URLSearchParams(search).get("mode") === "add" && access.workspaceId !== "demo";
  const end = view === "connector-coverage" || adding ? undefined : <SearchFacetsSkeleton />;
  return (
    <PageHostProvider
      title={title}
      mark={null}
      pageType={view === "connector-coverage" ? "overview" : "register"}
      areaTabs={connectorsViewTabs(access, view, end)}
    >
      {children}
    </PageHostProvider>
  );
}

/**
 * Area host for Connectors: All connectors, Connector coverage, Assets, and every connector's own page.
 * - The three views, for a member who may open more than one: the page title is `"Connectors"` and the views are tabs
 *   under it, each at the address it always had. A view page replaces these tabs with `connectorsViewTabs`, which adds
 *   its filters or links at the end of the same row.
 * - A connector's own page, Prowler's page of imported scans and a Prowler scan record keep their own title and a
 *   breadcrumb back to Connectors; they are records of the area, not one of its views, so they show none of its tabs.
 */
export default function ConnectorsShell({
  view,
  children,
}: {
  view: ConnectorAreaView;
  children: ReactNode;
}): ReactNode {
  const { t } = useTranslation("evidence-connectors");
  const { access, locationHref } = useWorkspaceRoute();
  const isProwlerRecord = isProwlerRecordPath(view, locationHref);
  const isAssetRecord = isAssetRecordPath(view, locationHref);
  const tabs = connectorsTabs(access);
  const isTabbedView = CONNECTOR_TAB_VIEWS.has(view) && !isProwlerRecord && !isAssetRecord && tabs.length > 1;

  const areaBreadcrumbs = useMemo<readonly BreadcrumbSegment[]>(() => {
    const firstAllowedHref = firstAllowedConnectorsAreaHref(access);
    const connectorsParentHref =
      firstAllowedHref && firstAllowedHref !== workspaceHref(view)
        ? firstAllowedHref
        : undefined;

    if (view === "connectors") {
      return [{ label: t("connectors.evidence") }, { label: t("connectors.connectors") }];
    }
    if (view === "connector-coverage") {
      return [
        { label: t("connectors.evidence") },
        { label: t("connectors.connectors") },
        { label: t("connectors.connectorCoverage") },
      ];
    }
    if (view === "assets") {
      return isAssetRecord
        ? [
          { label: t("connectors.evidence") },
          { label: t("connectors.connectors"), href: connectorsParentHref },
          { label: t("connectors.assets"), href: workspaceHref("assets") },
        ]
        : [{ label: t("connectors.evidence") }, { label: t("connectors.connectors") }, { label: t("connectors.assets") }];
    }
    if (view === "prowler-scans") {
      if (isProwlerRecord) {
        return [
          { label: t("connectors.evidence") },
          { label: t("connectors.connectors"), href: connectorsParentHref },
          { label: t("connectors.prowler"), href: workspaceHref("prowler-scans") },
        ];
      }
      return [
        { label: t("connectors.evidence") },
        { label: t("connectors.connectors"), href: connectorsParentHref },
        { label: t("connectors.prowler") },
      ];
    }
    if (view === "task-sync") {
      return [
        { label: t("connectors.evidence") },
        { label: t("connectors.connectors"), href: connectorsParentHref },
        { label: t("taskSync.title") },
      ];
    }
    const provider = VIEW_TO_PROVIDER.get(view);
    const providerLabel = provider ? providerDisplay[provider].label : view;
    return [
      { label: t("connectors.evidence") },
      { label: t("connectors.connectors"), href: connectorsParentHref ?? workspaceHref("connectors") },
      { label: providerLabel },
    ];
  }, [access, isAssetRecord, isProwlerRecord, view, t]);

  return (
    <PageHostProvider
      title={connectorsAreaTitle(view, access, locationHref)}
      mark={isTabbedView ? null : undefined}
      areaTabs={isTabbedView ? <AreaNav label={t("connectors.connectorsSections")} currentId={view} items={tabs} /> : null}
      areaBreadcrumbs={areaBreadcrumbs}
    >
      {children}
    </PageHostProvider>
  );
}
