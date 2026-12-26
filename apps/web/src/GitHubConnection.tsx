import type { ConnectorActions } from "./connector-screen/ConnectorActions";
import ConnectorScreen from "./connector-screen/ConnectorScreen";
import { connectorCount, connectorText } from "./connectors/connectorText";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { cloneElement, useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "./api";
import { collectionBlock, CollectionNotice, collectionRefusals } from "./connectors/CollectionNotice";
import { useCredentialChange } from "./connectors/connectionMenu";
import { useConnectionRemoval } from "./connectors/useConnectionRemoval";
import { ConnectionStateText } from "./connectors/ConnectionStateText";
import { onConnectorsReloaded } from "./connectors/connectorSettings";
import { rowReason } from "./connectors/ConnectorResults";
import { withheldRow } from "./connectors/countedRows";
import VulnerabilityFeedRegion from "./connectors/VulnerabilityFeedRegion";
import { providerDisplay } from "./connectors/providerDisplay";
import { loadInventory, setConnected, type Connector } from "./connectors/transport";
import { apiErrorCode, isAuthError } from "./shared/apiError";
import { isRecord } from "./shared/decoders";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";
import { useConnectionVerification } from "./github-connection/ConnectionVerification";
import { useCreateGitHubApp } from "./github-connection/CreateGitHubApp";
import { EmergencyChangesRegion, RecordApprovalDrawer, type ApprovalTarget } from "./github-connection/EmergencyChanges";
import GitHubNotSetUp from "./github-connection/GitHubNotSetUp";
import { useExampleIdentity } from "./example-roles/useExampleRoster";
import GitHubRepositories, { GitHubRepositoryDecisionOverlay } from "./github-connection/GitHubRepositories";
import { connectorRequest } from "./github-connection/request";
import {
  repositoryTarget,
  RepositorySelect,
  selectedRepositories,
  type SelectedRepository,
} from "./github-connection/RepositorySelect";
import { githubCatalogQuery, githubConnectionKeys } from "./github-connection/queries";
import { githubTestRows, repositoryTestRows, type TestedRepository } from "./github-connection/testRows";
import { PermissionsBanner, SettingsTestsDrawer, withOpenTests } from "./github-connection/SettingsTests";
import { useRepositories } from "./github-connection/useRepositories";
import { useSettingsTests } from "./github-connection/useSettingsTests";
import {
  GitHubRunHistory,
  githubScheduleActions,
  GitHubScheduleDialog,
  GitHubScheduleFact,
  scheduleNextRun,
  showsGitHubSchedule,
  useGitHubSchedule,
} from "./GitHubSchedule";
import GitHubWindow from "./GitHubWindow";
import { evidenceHref } from "./WorkspaceOverview";
import { DateText } from "./ui/DateText";
import { useActionToast } from "./ui/feedback";
import { ContentStack, Facts, MachineText, PageFailure } from "./ui/layout";
import { CollectionCoverageText } from "./collection-coverage/CollectionCoverageText";
import { ConfirmDialog } from "./ui/overlay/Dialogs";
import { FormDrawer } from "./ui/overlay/FormDrawer";
import { refuseUnlessDeferred } from "./ui/overlay/formAuthGuard";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import { RegionSkeleton } from "./ui/states/PageSkeleton";
import { WorkspacePending } from "./WorkspaceFeedback";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";
import { REVALIDATE_INTERVAL_MS } from "./shared/queryTiming";

const connectorPath = "/api/connectors/github";
const maxPullRequestNumber = 4_294_967_295;
const GITHUB_HEADER = {
  title: providerDisplay.github.label,
  provider: "github",
} as const;

type ConnectionScope = { workspaceId: string; memberId: string };
/** `repository` is the deployment's own repository; a deployment that names none leaves it out. */
type ConfiguredConnection = ConnectionScope & { configured: true; repository?: string };
type Connection = ConfiguredConnection | (ConnectionScope & { configured: false });
type State =
  | { kind: "loading" | "error" }
  | {
    kind: "ready";
    connection: Connection;
    connector: Connector | undefined;
    signal: AbortSignal;
    loadedAt: string;
    refreshError: boolean;
  };

/** A signed-out or refused read: the session's own sign-in and refusal path answers it. */
function accessFailure(error: unknown): ApiError | undefined {
  if (isAuthError(error)) return error;
}

function refuse(controller: AbortController | null, refused: ApiError, onAccessChange: (error: ApiError) => void) {
  refuseUnlessDeferred(onAccessChange, refused, () => controller?.abort());
}

/** When the inventory cannot be read, the last known state stays and the server still refuses what it must. */
async function loadGitHubConnector(
  scope: ConnectionScope,
  signal: AbortSignal,
  lastKnown: Connector | undefined,
): Promise<Connector | undefined> {
  const access: WorkspaceAccess = { ...scope, role: "operator" };
  try {
    return (await loadInventory(access, signal)).find((item) => item.provider === "github");
  } catch (error) {
    if (accessFailure(error)) throw error;
    return lastKnown;
  }
}

async function loadConnection(signal: AbortSignal): Promise<Connection> {
  const payload = await connectorRequest(connectorPath, { signal });
  if (!isRecord(payload)
    || typeof payload.workspaceId !== "string" || !payload.workspaceId
    || typeof payload.memberId !== "string" || !payload.memberId
    || typeof payload.configured !== "boolean") {
    throw new Error("Invalid GitHub connection");
  }
  const scope = { workspaceId: payload.workspaceId, memberId: payload.memberId };
  if (!payload.configured) return { ...scope, configured: false };
  const repository = payload.repository;
  if (repository === undefined || repository === null) return { ...scope, configured: true };
  if (typeof repository !== "string" || !/^[\w.-]+\/[\w.-]+$/.test(repository)) {
    throw new Error("Invalid configured repository");
  }
  return { ...scope, configured: true, repository };
}

function sameConnector(previous: Connector | undefined, next: Connector | undefined) {
  const facts = (connector: Connector | undefined) =>
    JSON.stringify([
      connector?.collection, connector?.disconnected, connector?.collectedResource, connector?.secretProblem,
      connector?.health, connector?.healthReason, connector?.lastRunCoverage, connector?.lastCompleteRunAt,
      connector?.nextRunAt,
    ]);
  return facts(previous) === facts(next);
}

function sameConnection(previous: Connection | undefined, next: Connection) {
  return previous?.workspaceId === next.workspaceId && previous.memberId === next.memberId
    && previous.configured === next.configured
    && (!previous.configured || (next.configured && previous.repository === next.repository));
}

function captureError(failure: unknown) {
  const code = apiErrorCode(failure);
  if (code === "pull_request_not_found") return connectorText("providers.github.pullRequestNotFound");
  return (code && collectionRefusals.get(code)) || connectorText("providers.github.couldNotRecordThisPullRequestTryAgain");
}

function CapturePullRequest({
  connection,
  signal,
  blocked,
  selected,
  onAccessFailure,
  onHealthChanged,
  onClose,
}: {
  connection: ConfiguredConnection;
  signal: AbortSignal;
  blocked: boolean;
  selected: SelectedRepository[];
  onAccessFailure: (error: unknown) => boolean;
  onHealthChanged: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [number, setNumber] = useState("");
  const [chosen, setChosen] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const value = number.trim();
  const pullRequest = Number(value);
  const repositoryId = repositoryTarget(selected, chosen);
  const valid = /^[0-9]+$/.test(value) && pullRequest > 0 && pullRequest <= maxPullRequestNumber
    && (selected.length < 2 || repositoryId !== undefined);

  async function submit() {
    if (signal.aborted || submitting.current || !valid || blocked) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      const payload = await connectorRequest(`${connectorPath}/capture`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workspaceId: connection.workspaceId,
          pullRequest,
          ...(repositoryId !== undefined ? { repositoryId } : {}),
        }),
        signal,
      });
      if (signal.aborted) return;
      if (!isRecord(payload) || typeof payload.checkId !== "string" || !payload.checkId) {
        throw new Error("Invalid captured check");
      }
      window.location.assign(evidenceHref(payload.checkId));
    } catch (failure) {
      if (signal.aborted) return;
      if (!onAccessFailure(failure)) {
        setError(captureError(failure));
        onHealthChanged();
      }
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={t("providers.github.recordPullRequest")}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("providers.github.recordPullRequest")}
      isSubmitting={busy}
      isSubmitDisabled={!valid || blocked}
      isDirty={number !== "" || chosen !== ""}
      error={error || undefined}
    >
      <RepositorySelect selected={selected} value={chosen} onChange={setChosen} isDisabled={busy} />
      <TextInput
        label={t("providers.common.pullRequestNumber")}
        type="text"
        inputMode="numeric"
        enterKeyHint="go"
        isRequired
        isDisabled={busy}
        value={number}
        onChange={setNumber}
      />
    </FormDrawer>
  );
}

function selectedCountText(count: number): string {
  if (count === 0) return connectorText("providers.github.noneSelected");
  return connectorText("providers.github.selectedCount", { count, amount: connectorCount(count) });
}

function ConfiguredView({
  access,
  connection,
  connector,
  signal,
  refreshNotice,
  onAccessFailure,
  onHealthChanged,
  onConnectorChange,
}: {
  /** The verified session, presets included: the schedule compares its reads with it. */
  access: WorkspaceAccess;
  connection: ConfiguredConnection;
  connector: Connector | undefined;
  signal: AbortSignal;
  refreshNotice?: ReactNode;
  onAccessFailure: (error: unknown) => boolean;
  onHealthChanged: () => void;
  onConnectorChange: (next: Connector) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { onAccessChange, search, onNavigateSearch } = useWorkspaceRoute();
  const queryClient = useQueryClient();
  const schedule = useGitHubSchedule(access, onAccessChange, runEnded);
  const catalog = useQuery(githubCatalogQuery(access));
  // What changes the connection's health also changes which results count.
  const healthChanged = () => {
    onHealthChanged();
    void catalog.refetch();
  };
  const settingsTests = useSettingsTests(connection, signal, onAccessFailure, (succeeded) => void runAnswered(succeeded));
  const reloadResults = () => {
    settingsTests.reload();
    void catalog.refetch();
  };
  const repositories = useRepositories(connection, signal, onAccessFailure, healthChanged, reloadResults);
  const verification = useConnectionVerification({ scope: connection, signal, onAccessFailure, onHealthChanged: healthChanged });
  /** The form for collecting by hand that is open. */
  const [collecting, setCollecting] = useState<"pull-request" | "window">();
  /** The retrospective approval form is open, for one listed change or for any. */
  const [approving, setApproving] = useState<{ target?: ApprovalTarget }>();
  const toast = useActionToast();
  /** Run again was pressed here, and its end is still to be said. */
  const awaitingEnd = useRef(false);

  /** The settings tests have answered; the pull requests of the same run may still be read. */
  async function runAnswered(succeeded: boolean) {
    awaitingEnd.current = succeeded;
    if (await schedule.refresh()) healthChanged();
    else runEnded();
  }

  function runEnded() {
    if (signal.aborted) return;
    healthChanged();
    settingsTests.reload();
    repositories.reload();
    if (!awaitingEnd.current) return;
    awaitingEnd.current = false;
    toast.done(t("providers.github.testsRan"));
  }

  const repositoriesHeading = useId();
  const [decidingRepositoryId, setDecidingRepositoryId] = useState<string>();
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const removal = useConnectionRemoval(access, "github");
  const selected = selectedRepositories(repositories.state);
  // The deployment's configured repository is read only until a repository is decided.
  const bootstrapRead = repositories.state.kind === "ready"
    && repositories.state.report.repositories.every((repository) => repository.decision === null);
  const block = collectionBlock(connector);
  const blocked = block !== undefined;
  const disconnected = block === "disconnected";
  // An answer about the connection as it was before a disconnect or a reconnect holds passes that no longer count.
  const wasDisconnected = useRef(disconnected);
  useLayoutEffect(() => {
    if (wasDisconnected.current === disconnected) return;
    wasDisconnected.current = disconnected;
    void queryClient.resetQueries({ queryKey: githubConnectionKeys.catalog(access), exact: true });
  }, [access, disconnected, queryClient]);
  // One kept from an earlier visit may be from before the disconnect too.
  const isOutdated = disconnected && catalog.isError;
  const isRunning = settingsTests.running || schedule.running;
  const hasRan = (settingsTests.state.kind === "ready" && settingsTests.state.report.lastRunAt !== null)
    || Boolean(connector?.lastCompleteRunAt);
  const report = settingsTests.state.kind === "ready" ? settingsTests.state.report : undefined;
  // The decisions as they stand now. The settings run knows only the repositories selected when it was last read.
  const testedRepositories: readonly TestedRepository[] | undefined = repositories.state.kind === "ready"
    ? selected.map(({ repositoryId, fullName }) => ({ targetId: repositoryId, name: fullName }))
    : report?.repositories;
  const repositoryResults = (testedRepositories ?? []).map(({ targetId, name }) => ({
    targetId,
    name,
    rows: isOutdated ? undefined : catalog.data && repositoryTestRows({ targetId, name }, report, catalog.data.entries),
  }));
  const repositoryNames = new Map(repositories.state.kind === "ready"
    ? repositories.state.report.repositories.map(({ repositoryId, fullName }) => [repositoryId, fullName])
    : []);
  const canRunTests = !blocked && settingsTests.state.kind === "ready" && (testedRepositories?.length ?? 0) > 0;
  const showFacts = (connector && connector.collection !== "disconnected") || Boolean(connection.repository && bootstrapRead);

  async function disconnect() {
    if (disconnecting || signal.aborted) return;
    setDisconnecting(true);
    setDisconnectError("");
    try {
      const operatorAccess: WorkspaceAccess = { ...connection, role: "operator" };
      const updated = await setConnected(operatorAccess, "github", false);
      if (signal.aborted) return;
      onConnectorChange(updated);
      setConfirmingDisconnect(false);
      toast.done(t("providers.github.githubIsDisconnected"));
    } catch (failure) {
      if (signal.aborted || onAccessFailure(failure)) return;
      setDisconnectError(t("providers.github.couldNotDisconnectGitHubTryAgain"));
    } finally {
      if (!signal.aborted) setDisconnecting(false);
    }
  }

  const connected = Boolean(connector && connector.collection !== "disconnected");
  // Another installation has repositories, results and a schedule of its own.
  const credentials = useCredentialChange(access, "github", connected, () => {
    settingsTests.reload();
    repositories.reload();
    void schedule.refresh();
  });
  const headerActions: ConnectorActions = {
    label: t("providers.github.moreGitHubConnectionActions"),
    schedule: githubScheduleActions(schedule),
    primary: {
      label: hasRan ? t("providers.common.runAgain") : t("providers.common.runNow"),
      loading: isRunning,
      disabled: !canRunTests,
      start: () => void settingsTests.run(),
    },
    items: [
      { label: t("providers.common.verifyConnection"), isDisabled: disconnected || verification.checking, onClick: () => void verification.verify() },
      { label: t("providers.github.recordPullRequest"), isDisabled: blocked, onClick: () => setCollecting("pull-request") },
      { label: t("connectors.githubSchedule.dateCollection"), isDisabled: blocked, onClick: () => setCollecting("window") },
      { label: t("providers.common.recordRetrospectiveApproval"), isDisabled: blocked || selected.length === 0, onClick: () => setApproving({}) },
      { type: "divider" as const },
      ...(credentials.items ?? []),
      ...(connected
        ? [
          { type: "divider" as const },
          {
            label: t("providers.common.disconnect"),
            variant: "destructive" as const,
            isDisabled: disconnecting,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          },
        ]
        : []),
      ...(removal.items(disconnected, !connected) ?? []),
    ],
  };

  const scheduleShown = showsGitHubSchedule(schedule);
  const fromSchedule = scheduleNextRun(schedule);
  const nextRunAt = fromSchedule !== undefined ? fromSchedule : connector?.nextRunAt ?? null;
  const facts = showFacts || scheduleShown ? (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        {connected && connector && (
          <>
            <MetadataListItem label={t("providers.common.connection")}>
              <ConnectionStateText connector={connector} />
            </MetadataListItem>
            {repositories.state.kind === "ready" && (
              <MetadataListItem label={t("providers.common.repositories")}>
                {selectedCountText(repositories.state.report.rollUp.selected)}
              </MetadataListItem>
            )}
          </>
        )}
        {scheduleShown && (
          <MetadataListItem label={t("providers.common.schedule")}>
            <GitHubScheduleFact state={schedule} />
          </MetadataListItem>
        )}
        {(connected || nextRunAt) && (
          <MetadataListItem label={t("providers.common.nextRun")}>
            {nextRunAt ? <DateText value={nextRunAt} withTime /> : t("providers.common.notScheduled")}
          </MetadataListItem>
        )}
        {schedule.summary?.coverage ? (
          <MetadataListItem label={t("providers.common.coverage")}>
            <CollectionCoverageText coverage={schedule.summary.coverage} hasReason={false} />
          </MetadataListItem>
        ) : connected && connector && (
          <MetadataListItem label={t("providers.github.lastCompleteRun")}>
            {connector.lastCompleteRunAt ? <DateText value={connector.lastCompleteRunAt} withTime /> : t("providers.github.noneYet")}
          </MetadataListItem>
        )}
        {connection.repository && bootstrapRead && (
          <MetadataListItem label={t("providers.common.repository")}>
            <MachineText>{connection.repository}</MachineText>
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.github.disconnectGitHub")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery2")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={disconnecting}
          error={disconnectError || undefined}
          onConfirm={() => void disconnect()}
        />
      </OverlayPresence>
      <GitHubRepositoryDecisionOverlay
        scope={connection}
        repositories={repositories}
        repositoryId={decidingRepositoryId}
        repositoriesHeading={repositoriesHeading}
        onAccessFailure={onAccessFailure}
        onClose={() => setDecidingRepositoryId(undefined)}
      />
      {credentials.dialog}
      {removal.dialog}
      <OverlayPresence value={collecting === "pull-request"}>
        <CapturePullRequest
          connection={connection}
          signal={signal}
          blocked={blocked}
          selected={selected}
          onAccessFailure={onAccessFailure}
          onHealthChanged={healthChanged}
          onClose={() => setCollecting(undefined)}
        />
      </OverlayPresence>
      <OverlayPresence value={collecting === "window"}>
        <GitHubWindow
          workspaceId={connection.workspaceId}
          memberId={connection.memberId}
          signal={signal}
          blocked={blocked}
          repositories={selected}
          onAccessFailure={onAccessFailure}
          onHealthChanged={healthChanged}
          onClose={() => setCollecting(undefined)}
        />
      </OverlayPresence>
      <OverlayPresence value={approving}>
        {(form) => (
          <RecordApprovalDrawer
            access={access}
            target={form.target}
            selected={selected}
            onRecorded={healthChanged}
            onClose={() => setApproving(undefined)}
          />
        )}
      </OverlayPresence>
      <SettingsTestsDrawer repositories={repositoryResults} />
      <GitHubScheduleDialog state={schedule} />
    </>
  );

  const testRows = githubTestRows(report, catalog.data?.entries ?? [], testedRepositories);
  const rows = isOutdated ? testRows.map((row) => withheldRow(row, "unavailable")) : testRows;
  const isReadingResults = catalog.isPending || settingsTests.state.kind === "loading" || repositories.state.kind === "loading";
  // Until these reads are in the page has no sentence to say. A later read that fails keeps the last results.
  const hasResults = catalog.data !== undefined && repositories.state.kind !== "loading" && (report !== undefined || settingsTests.state.kind === "unavailable");

  const collectionNotice = connector && block ? <CollectionNotice connector={connector} /> : undefined;
  // Either read can fail after the first time; what stands is as old as the older of the two that failed.
  const staleReads = [catalog.data && catalog.isError ? catalog.dataUpdatedAt : null, settingsTests.staleSince].filter((time) => time !== null);
  const resultsNotice = staleReads.length > 0 ? (
    <PageFailure
      kind="refresh"
      title={t("providers.github.couldNotLoadTheTestResults")}
      loadedAt={new Date(Math.min(...staleReads)).toISOString()}
      isRetrying={catalog.isFetching || settingsTests.reloading}
      onRetry={reloadResults}
    />
  ) : undefined;
  const permissionsNotice = report && report.missingPermissions.length > 0 ? <PermissionsBanner report={report} /> : undefined;
  const notice = refreshNotice || resultsNotice || collectionNotice || verification.notice || permissionsNotice ? (
    <ContentStack>
      {refreshNotice}
      {resultsNotice}
      {collectionNotice}
      {verification.notice}
      {permissionsNotice}
    </ContentStack>
  ) : undefined;

  return (
    <ConnectorScreen
      {...GITHUB_HEADER}
      actions={headerActions}
      notice={notice}
      facts={facts}
      leadFacts={[t("providers.common.repositories"), t("providers.common.coverage"), t("providers.github.lastCompleteRun")]}
      overlays={overlays}
      results={hasResults || disconnected ? {
        rows: hasResults ? rows : [],
        reasonOf: rowReason,
        withTime: true,
        isCounted: true,
        connection: {
          disconnected,
          running: isRunning,
          pending: hasResults ? undefined : catalog.isError && !catalog.isFetching ? "unavailable" : "loading",
          nextRunAt,
          latestRun: connector?.health === "failing" ? { failure: true, isAnyAttempt: true } : null,
        },
      } : undefined}
    >
      {isReadingResults && <RegionSkeleton label={t("connectors.say.loading")} />}
      {((!catalog.data && catalog.isError) || settingsTests.state.kind === "error") && (
        <PageFailure
          kind="load"
          title={t("providers.github.couldNotLoadTheTestResults")}
          isRetrying={catalog.isFetching || settingsTests.reloading}
          onRetry={reloadResults}
        />
      )}
      <GitHubRepositories
        repositories={repositories}
        headingId={repositoriesHeading}
        disconnected={disconnected}
        results={repositoryResults}
        isReadingResults={catalog.isPending}
        onSelectRepository={setDecidingRepositoryId}
        onOpenTests={(repositoryId) => onNavigateSearch(withOpenTests(search, repositoryId))}
      />
      {report && (
        <VulnerabilityFeedRegion
          feed={report.dependabotFeed}
          label={t("providers.github.dependabotFeed.switch")}
          notScanning={t("providers.github.dependabotFeed.notScanning")}
          save={settingsTests.saveDependabotFeed}
        />
      )}
      <EmergencyChangesRegion
        access={access}
        canRecord={!blocked}
        onRecord={(target) => setApproving({ target })}
      />
      <GitHubRunHistory state={schedule} repositoryNames={repositoryNames} />
    </ConnectorScreen>
  );
}

function NotConfiguredView({
  scope,
  refreshNotice,
  onAccessFailure,
}: {
  scope: ConnectionScope;
  refreshNotice?: ReactNode;
  onAccessFailure: (error: unknown) => boolean;
}) {
  const headingId = useId();
  const createApp = useCreateGitHubApp(scope, onAccessFailure);
  // The example workspace cannot connect a real account (the page says so), so it offers no App to create.
  const operator = { workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" } as const;
  const { isExampleWorkspace, settled } = useExampleIdentity(operator);
  const notice = refreshNotice && createApp.notice ? (
    <ContentStack>
      {refreshNotice}
      {createApp.notice}
    </ContentStack>
  ) : (refreshNotice ?? createApp.notice);
  return (
    <ConnectorScreen
      {...GITHUB_HEADER}
      headingId={headingId}
      setupAction={createApp.action && settled && !isExampleWorkspace ? cloneElement(createApp.action, {
        variant: "secondary",
        isDisabled: scope.workspaceId === "demo",
      }) : undefined}
      notice={notice}
      overlays={createApp.overlays}
    >
      <GitHubNotSetUp
        headingId={headingId}
        access={operator}
      />
    </ConnectorScreen>
  );
}

export default function GitHubConnection() {
  const { t } = useTranslation("evidence-connectors");
  const { access, onAccessChange } = useWorkspaceRoute();
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [retryingRefresh, setRetryingRefresh] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const revalidateRef = useRef<(() => Promise<void>) | null>(null);
  const refreshConnectorRef = useRef<(() => Promise<void>) | null>(null);
  const updateConnectorRef = useRef<((next: Connector) => void) | null>(null);

  function refresh() {
    lifetime.current?.abort();
    setRetryingRefresh(false);
    setState({ kind: "loading" });
    setAttempt((value) => value + 1);
  }

  const handleRetryRefresh = useCallback(() => {
    const run = revalidateRef.current;
    if (!run) return;
    setRetryingRefresh(true);
    void run().finally(() => {
      if (!lifetime.current?.signal.aborted) setRetryingRefresh(false);
    });
  }, []);

  const handleAccessFailure = useCallback((error: unknown) => {
    const refused = accessFailure(error);
    if (!refused) return false;
    refuse(lifetime.current, refused, onAccessChangeRef.current);
    return true;
  }, []);

  // Settings saved in the Connect form reach the server's connectors a moment later; read the page again then.
  useEffect(() => onConnectorsReloaded(() => revalidateRef.current?.()), []);

  const handleHealthChanged = useCallback(() => {
    void refreshConnectorRef.current?.();
  }, []);

  const handleConnectorChange = useCallback((next: Connector) => {
    updateConnectorRef.current?.(next);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    let current: Connection | undefined;
    let currentConnector: Connector | undefined;
    let capture: AbortController | undefined;
    let lastLoadedAt = "";
    let checking = false;

    async function refreshConnector() {
      if (controller.signal.aborted || !current?.configured) return;
      try {
        const connector = await loadGitHubConnector(
          current,
          withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS),
          currentConnector,
        );
        if (controller.signal.aborted || sameConnector(currentConnector, connector)) return;
        currentConnector = connector;
        setState((state) => (state.kind === "ready" ? { ...state, connector } : state));
      } catch (error) {
        if (controller.signal.aborted) return;
        const refused = accessFailure(error);
        if (refused) refuse(controller, refused, onAccessChangeRef.current);
      }
    }

    refreshConnectorRef.current = refreshConnector;
    updateConnectorRef.current = (next: Connector) => {
      if (controller.signal.aborted) return;
      currentConnector = next;
      setState((state) => (state.kind === "ready" ? { ...state, connector: next } : state));
    };

    async function revalidate() {
      if (controller.signal.aborted || checking) return;
      checking = true;
      try {
        const connection = await loadConnection(
          withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS),
        );
        const unchanged = sameConnection(current, connection);
        const connector = connection.configured
          ? await loadGitHubConnector(
            connection,
            withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS),
            unchanged ? currentConnector : undefined,
          )
          : undefined;
        if (controller.signal.aborted) return;
        const loadedAt = new Date().toISOString();
        lastLoadedAt = loadedAt;
        if (unchanged && sameConnector(currentConnector, connector)) {
          setState((state) => (
            state.kind === "ready" && state.refreshError
              ? { ...state, refreshError: false, loadedAt }
              : state
          ));
          return;
        }
        currentConnector = connector;
        if (unchanged) {
          setState((state) => (
            state.kind === "ready"
              ? { ...state, connector, refreshError: false, loadedAt }
              : state
          ));
          return;
        }
        capture?.abort();
        capture = new AbortController();
        current = connection;
        setState({
          kind: "ready",
          connection,
          connector,
          signal: AbortSignal.any([controller.signal, capture.signal]),
          loadedAt,
          refreshError: false,
        });
      } catch (error) {
        if (controller.signal.aborted) return;
        const refused = accessFailure(error);
        if (refused) {
          refuse(controller, refused, onAccessChangeRef.current);
          return;
        }
        if (current !== undefined) {
          setState((state) => (
            state.kind === "ready"
              ? { ...state, refreshError: true, loadedAt: lastLoadedAt || state.loadedAt }
              : state
          ));
          return;
        }
        controller.abort();
        setState({ kind: "error" });
      } finally {
        checking = false;
      }
    }

    revalidateRef.current = revalidate;
    const onFocus = () => void revalidate();
    const onVisible = () => {
      if (!document.hidden) onFocus();
    };
    const interval = window.setInterval(onFocus, REVALIDATE_INTERVAL_MS);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisible);
    onFocus();
    return () => {
      revalidateRef.current = null;
      refreshConnectorRef.current = null;
      updateConnectorRef.current = null;
      controller.abort();
      window.clearInterval(interval);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [attempt]);

  switch (state.kind) {
    case "loading":
      return (
        <ConnectorScreen {...GITHUB_HEADER}>
          <WorkspacePending view="github" />
        </ConnectorScreen>
      );
    case "error":
      return (
        <ConnectorScreen
          {...GITHUB_HEADER}
          failure={{ title: t("providers.github.couldNotLoadGitHubConnection"), onRetry: refresh }}
        />
      );
    case "ready": {
      const refreshNotice = state.refreshError ? (
        <PageFailure
          kind="refresh"
          title={t("providers.github.couldNotRefreshGitHubConnection")}
          loadedAt={state.loadedAt}
          isRetrying={retryingRefresh}
          onRetry={handleRetryRefresh}
        />
      ) : undefined;
      if (state.connection.configured && !access) return null;
      return state.connection.configured && access
        ? (
          <ConfiguredView
            access={access}
            key={JSON.stringify([state.connection.workspaceId, state.connection.memberId, state.connection.repository ?? null])}
            connection={state.connection}
            connector={state.connector}
            signal={state.signal}
            refreshNotice={refreshNotice}
            onAccessFailure={handleAccessFailure}
            onHealthChanged={handleHealthChanged}
            onConnectorChange={handleConnectorChange}
          />
        )
        : (
          <NotConfiguredView
            scope={state.connection}
            refreshNotice={refreshNotice}
            onAccessFailure={handleAccessFailure}
          />
        );
    }
  }
}
