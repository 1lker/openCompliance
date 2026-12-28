import { BackLink } from "../ui/layout/BackLink";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { useTranslation } from "react-i18next";
import { connectorCount, connectorText, searchText } from "./connectorText";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { ConnectorCatalogue } from "../connector-coverage/ConnectorCatalogue";
import ConnectorPeek from "../connector-coverage/ConnectorPeek";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { summarizeConnectorCoverage, type ConnectorCoverageSummary } from "../connector-coverage/summary";
import { readConnectorCoverage, type ConnectorCoverage, type CoverageConnector } from "../connector-coverage/transport";
import { suggestedConnectors } from "../program-profile/options";
import { programProfileQuery } from "../program-profile/transport";
import { hrefForViewSearch } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  EmptyState,
  FilterBar,
  FilterFooter,
  FilterSelector,
  Page,
  PageFailure,
} from "../ui/layout";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import { connectorRowHealth, needsAttention } from "./connectionState";
import { readAgainAfterConnectorReload, readAgainAfterKeyDeleted, switchConnector } from "./connectorSettings";
import { connectorsViewTabs } from "./ConnectorsShell";
import ConnectorDrawer, { type DrawerTask } from "./ConnectorDrawer";
import { movedRowFocusTarget } from "./rowFocus";
import ConnectorTable, {
  hasSecretReference, NextRun, SecretReference, type ConnectorAction, type ConnectorSection,
} from "./ConnectorTable";
import {
  CONNECTOR_CATEGORY_LABELS,
  CONNECTOR_CATEGORY_ORDER,
  canOpenProviderSetup,
  fileImportDisplay,
  listRowDisplay,
  providerDisplay,
  taskSyncDisplay,
  type ConnectorCategory,
} from "./providerDisplay";
import {
  deletesKeyOnDisconnect,
  reconnectsOnOwnScreen,
  type Connector, type ConnectorProvider, type Validation,
} from "./transport";
import { useConnectorRows, type ConnectorListRow } from "./useConnectorRows";
import { isFailure, useConnectorInventory, type Failure } from "./useConnectorInventory";
import { PageUnavailable } from "../routes/ViewUnavailable";

/** The group the bar above the list shows alone. */
type StatusFilter = "all" | SectionId;
type CategoryFilter = "all" | ConnectorCategory;

function parseStatus(value: string | null | undefined): StatusFilter {
  return SECTIONS.find((section) => section.id === value)?.id ?? "all";
}

function parseCategory(value: string | null | undefined) {
  return CONNECTOR_CATEGORY_ORDER.find((key) => key === value);
}

// Keep the inventory filters in the catalogue address so a copied link can return to the same list.
function connectorsSearch(query: string, status: StatusFilter, category: CategoryFilter,
  catalogue?: { query: string; category?: ConnectorCategory }) {
  const params = new URLSearchParams({ view: "connectors" });
  if (query) params.set("q", query);
  if (status !== "all") params.set("status", status);
  if (category !== "all") params.set("category", category);
  if (catalogue) {
    params.set("mode", "add");
    if (catalogue.query) params.set("catalogueQ", catalogue.query);
    if (catalogue.category) params.set("catalogueCategory", catalogue.category);
  }
  return `?${params}`;
}

const CATEGORY_OPTIONS: { value: CategoryFilter; label: string }[] = [
  { value: "all", get label() { return connectorText("connectors.allCategories"); } },
  ...CONNECTOR_CATEGORY_ORDER.map((category) => ({
    value: category,
    get label() { return CONNECTOR_CATEGORY_LABELS[category]; },
  })),
];

type RowBucket = "attention" | "unfinished" | "connected" | "ready" | "not_enabled";

const BUCKET_RANK: Record<RowBucket, number> = {
  attention: 0,
  unfinished: 1,
  connected: 2,
  ready: 3,
  not_enabled: 4,
};

function rowBucket(row: ConnectorListRow): RowBucket {
  if (needsAttention(row)) return "attention";
  if (row.kind === "not_enabled") return "not_enabled";
  const health = connectorRowHealth(row);
  if (health === "configured") return "unfinished";
  if (health === "verified") return "connected";
  return "ready";
}

type SectionId = "attention" | "unfinished" | "connected" | "named" | "not_connected";

/** The list is grouped by connection state, in the order a reader acts on it. */
const SECTIONS: readonly { id: SectionId; label: string }[] = [
  { id: "attention", get label() { return connectorText("connectors.needsAttention"); } },
  { id: "unfinished", get label() { return connectorText("connectors.finishConnecting"); } },
  // The rows carry the connection's own badge, so the group says what sets them apart: nothing in them needs a look.
  { id: "connected", get label() { return connectorText("connectors.working"); } },
  // The tools the company profile names and nobody connected yet: what a new workspace connects first.
  { id: "named", get label() { return connectorText("connectors.toolsYouUse"); } },
  { id: "not_connected", get label() { return connectorText("connectors.notConnected"); } },
];

/**
 * The group a row is listed in. A row still reading its state waits with the connected ones until its state is known.
 */
function sectionOf(row: ConnectorListRow, named: ReadonlySet<string>): SectionId {
  if (needsAttention(row)) return "attention";
  const health = connectorRowHealth(row);
  // Settings are saved and the source was never reached: a consent or a first read is still owed, so the row is listed
  // on its own, open, above the connections that work.
  if (health === "configured") return "unfinished";
  if (health !== "not_configured") return "connected";
  return named.has(row.provider) ? "named" : "not_connected";
}

type SectionGroup = { id: SectionId; label: string; rows: ConnectorListRow[]; startsOpen: boolean; foldKey: string };

/** Connected rows start open while they are few enough to read at a glance. */
const OPEN_CONNECTED_ROWS = 12;

const SECTION_VARIANTS = {
  attention: "warning", unfinished: "accent", connected: "success", named: "accent-soft", not_connected: "neutral",
} as const satisfies Record<SectionId, BarSegment["variant"]>;

function sectionGroups(rows: readonly ConnectorListRow[], named: ReadonlySet<string>, searching: boolean, namedPending: boolean): SectionGroup[] {
  const groups = SECTIONS
    .map(({ id, label }) => ({ id, label, rows: rows.filter((row) => sectionOf(row, named) === id) }))
    .filter((group) => group.rows.length > 0);
  return groups.map((group) => ({
    ...group,
    startsOpen: searching || group.id === "attention" || group.id === "unfinished" || group.id === "named"
      // Alone on the page, a folded group would read as an empty list.
      || (groups.length === 1 && !namedPending)
      || (group.id === "connected" && group.rows.length <= OPEN_CONNECTED_ROWS),
    foldKey: searching ? `search:${group.id}` : group.id,
  }));
}

function sortConnectorRows(rows: readonly ConnectorListRow[]): ConnectorListRow[] {
  return [...rows].sort((left, right) => {
    const rankDiff = BUCKET_RANK[rowBucket(left)] - BUCKET_RANK[rowBucket(right)];
    if (rankDiff !== 0) return rankDiff;
    return listRowDisplay(left.provider).label.localeCompare(listRowDisplay(right.provider).label, i18n.language);
  });
}

type Task =
  | { kind: DrawerTask; connector: Connector; error: string }
  | { kind: "disconnect"; connector: Connector; error: string };

function disconnectDescription(provider: ConnectorProvider): string {
  const base = connectorText("connectors.noNewRunStartsIncludingScheduledRuns");
  if (provider === "google_workspace") {
    return connectorText("connectors.disconnectGoogle", { base });
  }
  if (provider === "jumpcloud") {
    return connectorText("connectors.disconnectJumpCloud", { base });
  }
  if (deletesKeyOnDisconnect(provider)) {
    const label = providerDisplay[provider].label;
    return connectorText("connectors.disconnectAndDelete", { base, name: label });
  }
  return connectorText("connectors.disconnectLater", { base });
}

export default function ConnectorInventory({ access, search = "", onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search?: string;
  onNavigateSearch?: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { isExampleWorkspace } = useExampleIdentity(access);
  const vm = useConnectorInventory(access, onAccessChange);
  const { rows, fileImportRows, taskSyncRows, isTaskSyncUnread, failed: unreadOwn, failedFileImports, retry: retryOwn } = useConnectorRows(access, vm.connectors, vm.refused);
  // The list draws the connectors and, with them, the file-import sources; the catalogue and the peek take connectors only.
  const listRows = useMemo<ConnectorListRow[]>(() => [...rows, ...fileImportRows, ...taskSyncRows], [rows, fileImportRows, taskSyncRows]);
  const unreadLabels = [
    ...unreadOwn.map((provider) => providerDisplay[provider].label),
    ...failedFileImports.map((source) => fileImportDisplay[source].label),
    ...(isTaskSyncUnread ? [taskSyncDisplay.label] : []),
  ];
  const canReadCoverage = access.workspaceId !== "demo" && !lacksViewCapability(access, "connector-coverage");
  const coverageQuery = useQuery<ConnectorCoverage>({
    queryKey: connectorCoverageKeys.view(access),
    queryFn: ({ signal }) => readConnectorCoverage(access, signal),
    enabled: canReadCoverage,
    retry: false,
    meta: { shellBackground: true },
  });
  // Read while rendering, so that the page renders again when the read fails; Retry then sees the failure.
  const coverageFailed = canReadCoverage && coverageQuery.isError;
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [inspectedProvider, setInspectedProvider] = useState<ConnectorProvider | null>(null);

  const searchParams = new URLSearchParams(search);
  const query = searchParams.get("q") ?? "";
  const statusFilter = parseStatus(searchParams.get("status"));
  const categoryFilter = parseCategory(searchParams.get("category")) ?? "all";
  const adding = searchParams.get("mode") === "add" && access.workspaceId !== "demo";
  const language = i18n.language;
  const needle = searchText(query.trim(), language);

  const sortedRows = useMemo(() => sortConnectorRows(listRows), [listRows]);
  const matchingRows = useMemo(() => sortedRows.filter((row) => {
    const display = listRowDisplay(row.provider);
    if (categoryFilter !== "all" && display.category !== categoryFilter) return false;
    if (!needle) return true;
    const categoryLabel = CONNECTOR_CATEGORY_LABELS[display.category];
    const kind = row.kind === "file_import" ? connectorText("connectors.fileImport") : row.kind === "task_sync" ? connectorText("taskSync.rowKind") : "";
    return searchText(`${display.label} ${display.resources} ${categoryLabel} ${row.provider.replaceAll("_", " ")} ${kind}`, language).includes(needle);
  }), [sortedRows, categoryFilter, needle, language]);

  const profile = useQuery({
    ...programProfileQuery(access),
    enabled: access.workspaceId !== "demo" && !lacksViewCapability(access, "program-profile"),
    meta: { shellBackground: true },
  });
  const answers = profile.data?.answers;
  const named = useMemo(() => new Set<string>(answers ? suggestedConnectors(answers) : []), [answers]);
  const allGroups = useMemo(() => sectionGroups(matchingRows, named, needle.length > 0 || categoryFilter !== "all", profile.isLoading), [matchingRows, named, profile.isLoading, needle, categoryFilter]);
  const groups = useMemo(
    () => (statusFilter === "all" ? allGroups : allGroups.filter((group) => group.id === statusFilter)
      .map((group) => ({ ...group, startsOpen: true, foldKey: `only:${group.id}` }))),
    [allGroups, statusFilter],
  );
  const filteredRows = useMemo(() => groups.flatMap((group) => group.rows), [groups]);
  const { groupOpen, toggle: toggleGroup } = usePageGroups(access, "connectors");
  const sections = useMemo<ConnectorSection[]>(
    () => groups.map(({ id, label, rows: groupRows, startsOpen, foldKey }) => ({
      id,
      label,
      rows: groupRows,
      isOpen: groupOpen(foldKey, startsOpen),
      onOpenChange: (isOpen: boolean) => toggleGroup(foldKey, isOpen),
    })),
    [groups, groupOpen, toggleGroup],
  );
  // A change can move a row to another group, which draws it again and drops the control that opened its dialog; the
  // dialog then returns focus to the row, or to its group when the group is folded.
  const actedProvider = useRef<ConnectorProvider | null>(null);
  const latestSections = useRef(sections);
  latestSections.current = sections;
  const returnFocus = useMemo<RefObject<HTMLElement | null>>(() => ({
    get current() {
      return actedProvider.current ? movedRowFocusTarget(actedProvider.current, latestSections.current) : null;
    },
  }), []);
  // Every row the list shows, in its order; the peek steps through the rows of the open groups only.
  const listedRows = useMemo(() => sections.flatMap((section) => section.rows), [sections]);
  const shownRows = useMemo(
    () => sections.flatMap((section) => (section.isOpen ? section.rows : [])),
    [sections],
  );

  const coverageConnectorByProvider = useMemo(() => {
    const map = new Map<ConnectorProvider, CoverageConnector>();
    if (!canReadCoverage) return map;
    for (const connector of coverageQuery.data?.connectors ?? []) {
      map.set(connector.provider, connector);
    }
    return map;
  }, [canReadCoverage, coverageQuery.data]);

  const coverageSummaryByProvider = useMemo(() => {
    const map = new Map<ConnectorProvider, ConnectorCoverageSummary>();
    for (const [provider, connector] of coverageConnectorByProvider) {
      map.set(provider, summarizeConnectorCoverage(connector));
    }
    return map;
  }, [coverageConnectorByProvider]);

  const inspectableProviders = useMemo(
    () => shownRows.flatMap((row) => (row.kind !== "file_import" && row.kind !== "task_sync" && coverageConnectorByProvider.has(row.provider) ? [row.provider] : [])),
    [shownRows, coverageConnectorByProvider],
  );

  const hasFilters = Boolean(needle) || statusFilter !== "all" || categoryFilter !== "all";
  const onlySearchActive = Boolean(needle) && statusFilter === "all" && categoryFilter === "all";
  const countText = hasFilters
    ? connectorText("connectors.filtered", { count: listRows.length, shown: connectorCount(filteredRows.length), number: connectorCount(listRows.length) })
    : connectorText("connectors.total", { count: listRows.length, number: connectorCount(listRows.length) });

  function updateFilters(q: string, status: StatusFilter, category: CategoryFilter) {
    onNavigateSearch?.(connectorsSearch(q, status, category), { replace: true, settled: true });
  }

  function updateCatalogue(nextQuery: string, category?: ConnectorCategory) {
    onNavigateSearch?.(connectorsSearch(query, statusFilter, categoryFilter, { query: nextQuery, category }),
      { replace: true, settled: true });
  }

  function act(connector: Connector, action: ConnectorAction) {
    setError("");
    actedProvider.current = connector.provider;
    if (action === "reconnect") void reconnect(connector);
    else setTask({ kind: action, connector, error: "" });
  }

  function exampleRestriction(provider: ConnectorProvider) {
    if (!isExampleWorkspace) return undefined;
    // The example fills gaps in the inventory. A configured account still has its own reference.
    const connector = vm.connectors?.find((item) => item.provider === provider);
    if (provider !== "slack" && connector?.secretReference.reference !== "example data, no credentials") return undefined;
    return t("connectors.exampleReadOnly", { name: providerDisplay[provider].label });
  }

  async function turnOff(provider: ConnectorProvider) {
    setError("");
    const restriction = exampleRestriction(provider);
    if (restriction) {
      toast.failed(restriction);
      return;
    }
    const label = providerDisplay[provider].label;
    try {
      await switchConnector(access, provider, false);
    } catch {
      toast.failed(t("connectors.couldNotBeTurnedOff", { name: label }));
      return;
    }
    toast.done(t("connectors.turnedOffItsTestsStopRunning", { name: label }));
    // The server loads every connector again after the change, so this page reads them again once it has.
    readAgainAfterConnectorReload(queryClient);
  }

  async function reconnect(connector: Connector) {
    if (reconnectsOnOwnScreen(connector.provider)) return;
    const outcome = await vm.setConnected(connector.provider, true);
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    toast.done(
      connector.provider === "jumpcloud"
        ? t("connectors.jumpCloudReconnected")
        : t("connectors.isConnectedAgain", { name: providerDisplay[connector.provider].label }),
    );
  }

  async function save(apply: () => Promise<Connector | Validation | Failure>, done: string) {
    if (!task) return;
    const outcome = await apply();
    if (isFailure(outcome)) {
      if (outcome.message) setTask({ ...task, error: outcome.message });
      return;
    }
    setTask(undefined);
    toast.done(done);
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register">
        <PageUnavailable />
      </Page>
    );
  }
  if (!vm.connectors && vm.status === "loading") return <WorkspacePending view="connectors" />;
  const retry = () => {
    if (vm.status === "error") void vm.reload();
    retryOwn();
    if (canReadCoverage && coverageFailed && !coverageQuery.isFetching) void coverageQuery.refetch();
  };
  if (!vm.connectors) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          title={t("connectors.connectorsCouldNotBeLoaded")}
          onRetry={retry}
        />
      </Page>
    );
  }

  const notice = (vm.status === "error" || unreadLabels.length > 0 || error) ? (
    <ContentStack>
      {(vm.status === "error" || unreadLabels.length > 0) && (
        <PageFailure
          kind="load"
          title={t("connectors.theLatestConnectorStateCouldNotBe")}
          description={unreadLabels.length > 0
            ? t("connectors.couldNotBeRead", { providers: new Intl.ListFormat(i18n.language).format(unreadLabels) })
            : undefined}
          onRetry={retry}
        />
      )}
      {error && <Banner status="error" role="alert" title={error} />}
    </ContentStack>
  ) : undefined;

  const activeCoverage = inspectedProvider ? (coverageConnectorByProvider.get(inspectedProvider) ?? null) : null;
  const hasFrameworks = (coverageQuery.data?.frameworks.length ?? 0) > 0;

  const overlays = (
    <>
      <OverlayPresence value={activeCoverage}>
        {(active) => {
          const activeIndex = inspectableProviders.indexOf(active.provider);
          const activeRow = rows.find((row) => row.provider === active.provider);
          const previousProvider = activeIndex > 0 ? inspectableProviders[activeIndex - 1] : undefined;
          const nextProvider = activeIndex >= 0 && activeIndex < inspectableProviders.length - 1
            ? inspectableProviders[activeIndex + 1]
            : undefined;
          return (
            <ConnectorPeek
              access={access}
              connector={active}
              hasFrameworks={hasFrameworks}
              onClose={() => setInspectedProvider(null)}
              onPrevious={previousProvider ? () => setInspectedProvider(previousProvider) : undefined}
              onNext={nextProvider ? () => setInspectedProvider(nextProvider) : undefined}
              hasNavigation={inspectableProviders.length > 1}
              runFacts={activeRow && (
                <>
                  {activeRow.kind === "inventory" && (
                    <MetadataListItem label={t("connectors.nextRun")}><NextRun connector={activeRow.connector} /></MetadataListItem>
                  )}
                  {hasSecretReference(activeRow) && (
                    <MetadataListItem label={t("connectors.secretReference")}><SecretReference row={activeRow} /></MetadataListItem>
                  )}
                </>
              )}
            />
          );
        }}
      </OverlayPresence>
      <OverlayPresence value={task && (task.kind === "scope" || task.kind === "rotate") ? task : null}>
        {(activeTask) => (
          <ConnectorDrawer task={activeTask.kind} connector={activeTask.connector} busy={vm.busy} error={activeTask.error}
            onClose={() => setTask(undefined)}
            onScope={(resources) => void save(() => vm.changeScope(activeTask.connector, resources), t("connectors.scopeSaved"))}
            onRotate={(reference) => void save(() => vm.rotate(activeTask.connector.provider, reference),
              t("connectors.secretReferenceRotatedTheNextRunUses"))} />
        )}
      </OverlayPresence>
      <OverlayPresence value={task?.kind === "disconnect" ? task : null}>
        {(activeTask) => (
          <ConfirmDialog
            onClose={() => setTask(undefined)}
            title={t("connectors.disconnect", { name: providerDisplay[activeTask.connector.provider].label })}
            description={disconnectDescription(activeTask.connector.provider)}
            actionLabel={t("connectors.disconnectAction")}
            isBusy={vm.busy}
            error={activeTask.error || undefined}
            returnFocusFallbackRef={returnFocus}
            onConfirm={() => {
              const { provider } = activeTask.connector;
              const restriction = exampleRestriction(provider);
              if (restriction) {
                setTask({ ...activeTask, error: restriction });
                return;
              }
              void save(async () => {
                const outcome = await vm.setConnected(provider, false);
                if (!isFailure(outcome) && deletesKeyOnDisconnect(provider)) readAgainAfterKeyDeleted(queryClient, access, provider);
                return outcome;
              }, t("connectors.isDisconnectedDetail", { name: providerDisplay[provider].label }));
            }}
          />
        )}
      </OverlayPresence>
    </>
  );

  const filterBar = (
    <FilterBar foldOnNarrow label={t("connectors.filterConnectors")} count={countText}>
      <TextInput
        label={t("connectors.searchConnectors")}
        isLabelHidden
        placeholder={t("connectors.searchConnectors")}
        startIcon="search"
        hasClear
        value={query}
        onChange={(value) => updateFilters(value, statusFilter, categoryFilter)}
      />
      <FilterSelector
        label={t("connectors.category")}
        isLabelHidden
        value={categoryFilter}
        defaultValue="all"
        options={CATEGORY_OPTIONS}
        onChange={(value) => updateFilters(query, statusFilter, parseCategory(value) ?? "all")}
      />
    </FilterBar>
  );

  return (
    <PageHostProvider areaTabs={connectorsViewTabs(access, "connectors", adding ? null : filterBar)}>
      <Page
        type="register"
        actions={access.workspaceId !== "demo" ? (
          <>
            {adding ? (
              <BackLink label={t("connectors.backToList")} variant="secondary"
                onClick={() => updateFilters(query, statusFilter, categoryFilter)} />
            ) : (
              <Button data-create-action="true" label={t("connectors.addConnector")} variant="primary"
                href={hrefForViewSearch(connectorsSearch(query, statusFilter, categoryFilter, { query: "" }))} />
            )}
          </>
        ) : undefined}
        notice={notice}
        overlays={overlays}
      >
        {adding ? (
          <ConnectorCatalogue access={access} rows={rows}
            query={searchParams.get("catalogueQ") ?? ""}
            category={parseCategory(searchParams.get("catalogueCategory"))}
            onFilter={updateCatalogue}
            onReconnect={(connector) => void reconnect(connector)} />
        ) : (
          <ContentStack>
          {allGroups.length > 1 && (
            <SegmentedBar
              isLead
              tone="solid"
              total={matchingRows.length}
              segments={allGroups.map((group) => ({ key: group.id, label: group.label, count: group.rows.length, variant: SECTION_VARIANTS[group.id] }))}
              filter={{
                label: t("connectors.showOnly"),
                selected: statusFilter === "all" ? null : statusFilter,
                onSelect: (key) => updateFilters(query, parseStatus(key), categoryFilter),
              }}
            />
          )}
          <ConnectorTable
            rows={listedRows}
            sections={sections}
            coverageByProvider={coverageSummaryByProvider}
            coveragePending={canReadCoverage && coverageQuery.isPending}
            coverageFailed={coverageFailed}
            hasFrameworks={hasFrameworks}
            inspectedProvider={inspectedProvider}
            onInspectCoverage={coverageConnectorByProvider.size > 0 ? setInspectedProvider : undefined}
            onAction={act}
            onTurnOff={(provider) => void turnOff(provider)}
            offersConnect={access.workspaceId !== "demo"}
            canOpenPage={(provider) => canOpenProviderSetup(access, provider)}
            emptyState={(
              <EmptyState
                headingLevel={2}
                variant="no-results"
                placement="region"
                action={(
                  <Button
                    label={onlySearchActive ? t("connectors.clearSearch") : t("connectors.clearFilters")}
                    variant="secondary"
                    onClick={() => updateFilters("", "all", "all")}
                  />
                )}
              >
                {t("connectors.noConnectorsMatch")}
              </EmptyState>
            )}
          />
          </ContentStack>
        )}
        {!adding && hasFilters && (
          <FilterFooter total={listRows.length} matching={filteredRows.length}
            onClear={filteredRows.length ? () => updateFilters("", "all", "all") : undefined} />
        )}
      </Page>
    </PageHostProvider>
  );
}
