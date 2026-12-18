import { useTranslation } from "react-i18next";
import { connectorCount, connectorText, searchText } from "./connectorText";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { ConnectorCatalogue } from "../connector-coverage/ConnectorCatalogue";
import ConnectorPeek from "../connector-coverage/ConnectorPeek";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { summarizeConnectorCoverage, type ConnectorCoverageSummary } from "../connector-coverage/summary";
import { readConnectorCoverage, type ConnectorCoverage, type CoverageConnector } from "../connector-coverage/transport";
import { hrefForViewSearch } from "../routes/paths";
import type { ApiError } from "../shared/apiError";
import { useExampleIdentity } from "../example-roles/useExampleRoster";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  DividerRows,
  EmptyState,
  FilterBar,
  FilterFooter,
  FilterSelector,
  InlineRow,
  MachineText,
  Page,
  PageFailure,
  Region,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import { connectorRowHealth, needsAttention } from "./connectionState";
import { readAgainAfterConnectorReload, switchConnector } from "./connectorSettings";
import { connectorsViewTabs } from "./ConnectorsShell";
import { ConnectorConnect } from "./ConnectorConnect";
import type { RowConnectProvider } from "./sections";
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
  type ConnectorCategory,
} from "./providerDisplay";
import {
  reconnectsOnOwnScreen,
  type Connector, type ConnectorProvider, type ResourceCheck, type Validation,
} from "./transport";
import { useConnectorRows, type ConnectorListRow } from "./useConnectorRows";
import { isFailure, useConnectorInventory, type Failure } from "./useConnectorInventory";
import { PageUnavailable } from "../routes/ViewUnavailable";

type StatusFilter = "all" | "connected" | "attention" | "not_connected";
type CategoryFilter = "all" | ConnectorCategory;

/** The list's connection states, as the quiet Status filter: every connector, then by connection state. */
const STATUS_OPTIONS: { value: StatusFilter; label: string }[] = [
  { value: "all", get label() { return connectorText("connectors.allStatuses"); } },
  { value: "connected", get label() { return connectorText("connectors.connected"); } },
  { value: "attention", get label() { return connectorText("connectors.needsAttention"); } },
  { value: "not_connected", get label() { return connectorText("connectors.notConnected"); } },
];

function parseStatus(value: string | null | undefined): StatusFilter {
  return STATUS_OPTIONS.some((option) => option.value === value) ? (value as StatusFilter) : "all";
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

function matchesStatusFilter(row: ConnectorListRow, filter: StatusFilter): boolean {
  if (filter === "all") return true;
  if (filter === "attention") return needsAttention(row);
  const health = connectorRowHealth(row);
  if (filter === "connected") {
    return health === "verified" || health === "failing" || health === "degraded" || health === "revoked";
  }
  // Saved settings that never reached the source are not a connection yet.
  return health === "not_configured" || health === "configured" || health === "loading";
}

type SectionId = "attention" | "unfinished" | "connected" | "not_connected";

/** Without a Status filter the list is grouped by connection state, in the order a reader acts on it. */
const SECTIONS: readonly { id: SectionId; label: string }[] = [
  { id: "attention", get label() { return connectorText("connectors.needsAttention"); } },
  { id: "unfinished", get label() { return connectorText("connectors.finishConnecting"); } },
  { id: "connected", get label() { return connectorText("connectors.connected"); } },
  { id: "not_connected", get label() { return connectorText("connectors.notConnected"); } },
];

/**
 * The group a row is listed in. A row still reading its state waits with the connected ones until its state is known.
 */
function sectionOf(row: ConnectorListRow): SectionId {
  if (needsAttention(row)) return "attention";
  const health = connectorRowHealth(row);
  // Settings are saved and the source was never reached: a consent or a first read is still owed, so the row is listed
  // on its own, open, above the connections that work.
  if (health === "configured") return "unfinished";
  return health === "not_configured" ? "not_connected" : "connected";
}

type SectionGroup = { id: SectionId; label: string; rows: ConnectorListRow[]; startsOpen: boolean; foldKey: string };

/**
 * The groups that have rows. Needs attention and Finish connecting start open; Connected starts open unless one of those
 * has rows (a search or category filter opens it); Not connected starts folded. A lone group always starts open.
 */
function sectionGroups(rows: readonly ConnectorListRow[], searching: boolean): SectionGroup[] {
  const groups = SECTIONS
    .map(({ id, label }) => ({ id, label, rows: rows.filter((row) => sectionOf(row) === id) }))
    .filter((group) => group.rows.length > 0);
  // While some connections need attention, the working ones fold so the exceptions are what the page shows; a search
  // or a category filter opens them again. Connected also starts folded while a row is still reading its state, so it
  // never folds on its own once open: when every row has read and none needs attention, it opens.
  const settled = rows.every((row) => connectorRowHealth(row) !== "loading");
  const hasProblems = !settled || groups.some((group) => group.id === "attention" || group.id === "unfinished");
  return groups.map((group) => {
    const startsOpen = groups.length === 1
      || (group.id === "connected" ? !hasProblems || searching : group.id !== "not_connected");
    // A fold choice holds while whether the group starts open stays the same, so a search that leaves a group the only
    // one opens it again.
    return { ...group, startsOpen, foldKey: `${group.id}:${startsOpen}` };
  });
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

type Result = { provider: ConnectorProvider; resources: ResourceCheck[] };

function disconnectDescription(provider: ConnectorProvider): string {
  const base = connectorText("connectors.noNewRunStartsIncludingScheduledRuns");
  if (provider === "google_workspace") {
    return connectorText("connectors.disconnectGoogle", { base });
  }
  if (provider === "jumpcloud") {
    return connectorText("connectors.disconnectJumpCloud", { base });
  }
  if (reconnectsOnOwnScreen(provider)) {
    const label = providerDisplay[provider].label;
    return connectorText("connectors.disconnectAndDelete", { base, name: label });
  }
  return connectorText("connectors.disconnectLater", { base });
}

function ValidationResult({ result }: { result: Result }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Region
      title={t("connectors.validation", { name: providerDisplay[result.provider].label })}
      mark={{ kind: "connector", id: result.provider }}
      headingId="connector-validation"
    >
      {result.resources.length === 0 && (
        <Text color="secondary">
          {t("connectors.installationChecked")}
        </Text>
      )}
      {result.resources.length > 0 && (
        <DividerRows kind="log">
          {result.resources.map((check) => (
            <InlineRow key={check.resource}>
              <MachineText>{check.resource}</MachineText>
              <LifecycleText
                kind="resource_check"
                state={check.reachable ? "reachable" : (check.problem ?? "unreachable")}
                detail={check.missingPermissions.length > 0 ? t("connectors.needs", { permissions: check.missingPermissions.join(", ") }) : undefined}
                size="supporting"
              />
            </InlineRow>
          ))}
        </DividerRows>
      )}
    </Region>
  );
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
  const { rows, fileImportRows, taskSyncRows, failed: unreadOwn, failedFileImports, retry: retryOwn } = useConnectorRows(access, vm.connectors, vm.refused);
  // The list draws the connectors and, with them, the file-import sources; the catalogue and the peek take connectors only.
  const listRows = useMemo<ConnectorListRow[]>(() => [...rows, ...fileImportRows, ...taskSyncRows], [rows, fileImportRows, taskSyncRows]);
  const unreadLabels = [
    ...unreadOwn.map((provider) => providerDisplay[provider].label),
    ...failedFileImports.map((source) => fileImportDisplay[source].label),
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
  const [connecting, setConnecting] = useState<RowConnectProvider | null>(null);
  const [error, setError] = useState("");
  const [result, setResult] = useState<Result>();
  const [inspectedProvider, setInspectedProvider] = useState<ConnectorProvider | null>(null);

  const searchParams = new URLSearchParams(search);
  const query = searchParams.get("q") ?? "";
  const statusFilter = parseStatus(searchParams.get("status"));
  const categoryFilter = parseCategory(searchParams.get("category")) ?? "all";
  const adding = searchParams.get("mode") === "add" && access.workspaceId !== "demo";
  const language = i18n.language;
  const needle = searchText(query.trim(), language);

  const sortedRows = useMemo(() => sortConnectorRows(listRows), [listRows]);
  const filteredRows = useMemo(() => sortedRows.filter((row) => {
    if (!matchesStatusFilter(row, statusFilter)) return false;
    const display = listRowDisplay(row.provider);
    if (categoryFilter !== "all" && display.category !== categoryFilter) return false;
    if (!needle) return true;
    const categoryLabel = CONNECTOR_CATEGORY_LABELS[display.category];
    const kind = row.kind === "file_import" ? connectorText("connectors.fileImport") : row.kind === "task_sync" ? connectorText("taskSync.rowKind") : "";
    return searchText(`${display.label} ${display.resources} ${categoryLabel} ${row.provider.replaceAll("_", " ")} ${kind}`, language).includes(needle);
  }), [sortedRows, statusFilter, categoryFilter, needle, language]);

  const groups = useMemo(
    () => (statusFilter === "all" ? sectionGroups(filteredRows, needle.length > 0 || categoryFilter !== "all") : undefined),
    [statusFilter, filteredRows, needle, categoryFilter],
  );
  const [foldChoices, setFoldChoices] = useState<Readonly<Record<string, boolean>>>({});
  const setGroupOpen = useCallback((foldKey: string, isOpen: boolean) => {
    setFoldChoices((choices) => ({ ...choices, [foldKey]: isOpen }));
  }, []);
  const sections = useMemo<ConnectorSection[] | undefined>(
    () => groups?.map(({ id, label, rows: groupRows, startsOpen, foldKey }) => ({
      id,
      label,
      rows: groupRows,
      isOpen: foldChoices[foldKey] ?? startsOpen,
      onOpenChange: (isOpen: boolean) => setGroupOpen(foldKey, isOpen),
    })),
    [groups, foldChoices, setGroupOpen],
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
  const listedRows = useMemo(() => sections?.flatMap((section) => section.rows) ?? filteredRows, [sections, filteredRows]);
  const shownRows = useMemo(
    () => sections?.flatMap((section) => (section.isOpen ? section.rows : [])) ?? filteredRows,
    [sections, filteredRows],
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

  const validatable = vm.connectors?.find((connector) => connector.actions.validate);

  async function validate(connector: Connector) {
    setError("");
    const outcome = await vm.validate(connector.provider);
    if (isFailure(outcome)) {
      if (outcome.message) setError(outcome.message);
      return;
    }
    setResult({ provider: connector.provider, resources: outcome.resources });
  }

  function act(connector: Connector, action: ConnectorAction) {
    setError("");
    actedProvider.current = connector.provider;
    if (action === "validate") void validate(connector);
    else if (action === "reconnect") void reconnect(connector);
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
    if ("connector" in outcome) setResult({ provider: task.connector.provider, resources: outcome.resources });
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
      <OverlayPresence value={connecting}>
        {(provider) => <ConnectorConnect provider={provider} access={access} onClose={() => setConnecting(null)} />}
      </OverlayPresence>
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
            onScope={(resources) => void save(() => vm.changeScope(activeTask.connector.provider, resources), t("connectors.scopeSaved"))}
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
              void save(() => vm.setConnected(provider, false),
                t("connectors.isDisconnectedDetail", { name: providerDisplay[provider].label }));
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
        label={t("connectors.status")}
        isLabelHidden
        value={statusFilter}
        defaultValue="all"
        options={STATUS_OPTIONS}
        onChange={(value) => updateFilters(query, parseStatus(value), categoryFilter)}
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
            {!adding && validatable && (
              <Button label={t("connectors.validate", { name: providerDisplay[validatable.provider].label })} variant="secondary"
                onClick={() => void validate(validatable)} />
            )}
            {adding ? (
              <Button label={t("connectors.backToList")} variant="secondary"
                onClick={() => updateFilters(query, statusFilter, categoryFilter)} />
            ) : (
              <Button label={t("connectors.addConnector")} variant="primary"
                href={hrefForViewSearch(connectorsSearch(query, statusFilter, categoryFilter, { query: "" }))} />
            )}
          </>
        ) : undefined}
        notice={notice}
        overlays={overlays}
      >
        {adding ? (
          <ConnectorCatalogue access={access} rows={rows} onConnect={setConnecting}
            query={searchParams.get("catalogueQ") ?? ""}
            category={parseCategory(searchParams.get("catalogueCategory"))}
            onFilter={updateCatalogue}
            onReconnect={(connector) => void reconnect(connector)} />
        ) : (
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
            onConnect={access.workspaceId === "demo" ? undefined : setConnecting}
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
        )}
        {!adding && hasFilters && (
          <FilterFooter total={listRows.length} matching={filteredRows.length}
            onClear={filteredRows.length ? () => updateFilters("", "all", "all") : undefined} />
        )}
        {!adding && result && <ValidationResult result={result} />}
      </Page>
    </PageHostProvider>
  );
}
