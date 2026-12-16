import { connectorText } from "./connectors/connectorText";
import { formatCount } from "./ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "./api";
import { collectionBlock, CollectionNotice, collectionRefusals } from "./connectors/CollectionNotice";
import { connectionHeaderLinks } from "./connectors/connectionMenu";
import { ConnectionStateText } from "./connectors/ConnectionStateText";
import { useExampleConnectorHeader } from "./connectors/ExampleConnectorSummary";
import { providerDisplay } from "./connectors/providerDisplay";
import { loadInventory, setConnected, type Connector } from "./connectors/transport";
import { apiErrorCode, isAuthError } from "./shared/apiError";
import { isRecord } from "./shared/decoders";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "./shared/timeouts";
import ConnectionVerification from "./github-connection/ConnectionVerification";
import { useCreateGitHubApp } from "./github-connection/CreateGitHubApp";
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
import SettingsTests, { SettingsTestsDrawer } from "./github-connection/SettingsTests";
import RecordedGitHubCoverage from "./github-connection/RecordedGitHubCoverage";
import { useRepositories } from "./github-connection/useRepositories";
import { useSettingsTests } from "./github-connection/useSettingsTests";
import {
  EnableGitHubSchedule,
  GitHubRunHistory,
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
import { Actions, ContentStack, Facts, MachineText, Page, PageFailure, PageHeaderMenu, Region } from "./ui/layout";
import { ConfirmDialog } from "./ui/overlay/Dialogs";
import { refuseUnlessDeferred } from "./ui/overlay/formAuthGuard";
import { OverlayPresence } from "./ui/overlay/OverlayPresence";
import { WorkspacePending } from "./WorkspaceFeedback";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";

const connectorPath = "/api/connectors/github";
const maxPullRequestNumber = 4_294_967_295;
const GITHUB_MARK = { kind: "connector", id: "github" } as const;
const GITHUB_HEADER = {
  title: providerDisplay.github.label,
  mark: GITHUB_MARK,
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
  return (code && collectionRefusals.get(code)) || connectorText("providers.github.couldNotRecordThisPullRequestTryAgain");
}

function CapturePullRequest({
  connection,
  signal,
  blocked,
  selected,
  onAccessFailure,
  onHealthChanged,
}: {
  connection: ConfiguredConnection;
  signal: AbortSignal;
  blocked: boolean;
  selected: SelectedRepository[];
  onAccessFailure: (error: unknown) => boolean;
  onHealthChanged: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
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

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <Region title={tProvider("providers.github.singlePullRequest")}>
      <form onSubmit={(event) => void submit(event)}>
        <ContentStack>
          <RepositorySelect selected={selected} value={chosen} onChange={setChosen} isDisabled={busy} />
          <TextInput
            label={tProvider("providers.common.pullRequestNumber")}
            type="text"
            inputMode="numeric"
            enterKeyHint="go"
            isRequired
            isDisabled={busy}
            value={number}
            onChange={setNumber}
          />
          {error && <Banner status="error" role="alert" title={error} />}
          <Actions stretchBelow="narrow">
            <Button
              type="submit"
              label={tProvider("providers.github.recordPullRequest")}
              variant="secondary"
              isLoading={busy}
              isDisabled={!valid || blocked}
            />
          </Actions>
        </ContentStack>
      </form>
    </Region>
  );
}

function selectedCountText(count: number): string {
  if (count === 0) return connectorText("providers.github.noneSelected");
  return connectorText("providers.github.selectedCount", { count: count, amount: formatCount(count) });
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { onAccessChange } = useWorkspaceRoute();
  const schedule = useGitHubSchedule(access, onAccessChange);
  const settingsTests = useSettingsTests(connection, signal, onAccessFailure, onHealthChanged);
  const repositories = useRepositories(connection, signal, onAccessFailure, onHealthChanged, settingsTests.reload);
  const toast = useActionToast();
  const repositoriesHeading = useId();
  const [decidingRepositoryId, setDecidingRepositoryId] = useState<string>();
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const selected = selectedRepositories(repositories.state);
  // The deployment's configured repository is read only until a repository is decided.
  const bootstrapRead = repositories.state.kind === "ready"
    && repositories.state.report.repositories.every((repository) => repository.decision === null);
  const block = collectionBlock(connector);
  const blocked = block !== undefined;
  const disconnected = block === "disconnected";
  const hasRan = (settingsTests.state.kind === "ready" && settingsTests.state.report.lastRunAt !== null)
    || Boolean(connector?.lastCompleteRunAt);
  const canRunTests = !blocked && settingsTests.state.kind === "ready" && settingsTests.state.report.repositories.length > 0;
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
      toast.done(tProvider("providers.github.githubIsDisconnected"));
    } catch (failure) {
      if (signal.aborted || onAccessFailure(failure)) return;
      setDisconnectError(tProvider("providers.github.couldNotDisconnectGitHubTryAgain"));
    } finally {
      if (!signal.aborted) setDisconnecting(false);
    }
  }

  const headerActions = (
    <>
      <EnableGitHubSchedule state={schedule} />
      <Button
        label={hasRan ? tProvider("providers.common.runAgain") : tProvider("providers.common.runNow")}
        variant="secondary"
        isLoading={settingsTests.running}
        isDisabled={!canRunTests}
        onClick={() => void settingsTests.run()}
      />
      <PageHeaderMenu
        label={tProvider("providers.github.moreGitHubConnectionActions")}
        items={[
          ...connectionHeaderLinks,
          ...(connector && connector.collection !== "disconnected"
            ? [
              { type: "divider" as const },
              {
                label: tProvider("providers.common.disconnect"),
                variant: "destructive" as const,
                isDisabled: disconnecting,
                onClick: () => {
                  setDisconnectError("");
                  setConfirmingDisconnect(true);
                },
              },
            ]
            : []),
        ]}
      />
    </>
  );

  const connected = Boolean(connector && connector.collection !== "disconnected");
  const scheduleShown = showsGitHubSchedule(schedule);
  const fromSchedule = scheduleNextRun(schedule);
  const nextRunAt = fromSchedule !== undefined ? fromSchedule : connector?.nextRunAt ?? null;
  const facts = showFacts || scheduleShown ? (
    <ContentStack as="section" aria-label={tProvider("providers.common.connection")}>
      <Facts placement="page">
        {connected && connector && (
          <>
            <MetadataListItem label={tProvider("providers.common.connection")}>
              <ConnectionStateText connector={connector} />
            </MetadataListItem>
            {repositories.state.kind === "ready" && (
              <MetadataListItem label={tProvider("providers.common.repositories")}>
                {selectedCountText(repositories.state.report.rollUp.selected)}
              </MetadataListItem>
            )}
          </>
        )}
        {scheduleShown && (
          <MetadataListItem label={tProvider("providers.common.schedule")}>
            <GitHubScheduleFact state={schedule} />
          </MetadataListItem>
        )}
        {connected && connector && (
          <MetadataListItem label={tProvider("providers.github.lastCompleteRun")}>
            {connector.lastCompleteRunAt ? <DateText value={connector.lastCompleteRunAt} withTime /> : tProvider("providers.github.noneYet")}
          </MetadataListItem>
        )}
        {(connected || nextRunAt) && (
          <MetadataListItem label={tProvider("providers.common.nextRun")}>
            {nextRunAt ? <DateText value={nextRunAt} withTime /> : tProvider("providers.common.notScheduled")}
          </MetadataListItem>
        )}
        {connection.repository && bootstrapRead && (
          <MetadataListItem label={tProvider("providers.common.repository")}>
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
          title={tProvider("providers.github.disconnectGitHub")}
          description={tProvider("providers.common.noNewRunStartsIncludingScheduledRunsEvery2")}
          actionLabel={tProvider("providers.common.disconnect")}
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
      <SettingsTestsDrawer tests={settingsTests} />
      <GitHubScheduleDialog state={schedule} />
    </>
  );

  const collectionNotice = connector && block ? <CollectionNotice connector={connector} /> : undefined;
  const notice = refreshNotice && collectionNotice ? (
    <ContentStack>
      {refreshNotice}
      {collectionNotice}
    </ContentStack>
  ) : (refreshNotice ?? collectionNotice);

  return (
    <Page
      type="connection"
      {...GITHUB_HEADER}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <GitHubRepositories
        repositories={repositories}
        headingId={repositoriesHeading}
        disconnected={disconnected}
        onSelectRepository={setDecidingRepositoryId}
      />
      <SettingsTests tests={settingsTests} blocked={blocked} />
      <GitHubRunHistory state={schedule} />
      <RecordedGitHubCoverage access={access} onAccessChange={onAccessChange} placement="connector" />
      <ConnectionVerification
        scope={connection}
        signal={signal}
        disconnected={disconnected}
        onAccessFailure={onAccessFailure}
        onHealthChanged={onHealthChanged}
      />
      <CapturePullRequest
        connection={connection}
        signal={signal}
        blocked={blocked}
        selected={selected}
        onAccessFailure={onAccessFailure}
        onHealthChanged={onHealthChanged}
      />
      <GitHubWindow
        workspaceId={connection.workspaceId}
        memberId={connection.memberId}
        signal={signal}
        blocked={blocked}
        repositories={selected}
        onAccessFailure={onAccessFailure}
        onHealthChanged={onHealthChanged}
      />
    </Page>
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const headingId = useId();
  const createApp = useCreateGitHubApp(scope, onAccessFailure);
  // The example workspace cannot connect a real account (the page says so), so it offers no App to create.
  const operator = { workspaceId: scope.workspaceId, memberId: scope.memberId, role: "operator" } as const;
  const { isExampleWorkspace, settled } = useExampleIdentity(operator);
  const exampleHeader = useExampleConnectorHeader("github", operator);
  const notice = refreshNotice && createApp.notice ? (
    <ContentStack>
      {refreshNotice}
      {createApp.notice}
    </ContentStack>
  ) : (refreshNotice ?? createApp.notice);
  return (
    <Page
      type="connection"
      {...GITHUB_HEADER}
      headingId={headingId}
      actions={settled && !isExampleWorkspace ? createApp.action : undefined}
      status={exampleHeader.status}
      notice={notice ?? exampleHeader.notice}
      overlays={createApp.overlays}
    >
      <GitHubNotSetUp
        headingId={headingId}
        consequence={tProvider("providers.github.pullRequestApprovalsAndRepositorySettingsCannotBe")}
        access={operator}
        exampleInHeader
      />
    </Page>
  );
}

export default function GitHubConnection() {
  const { t: tProvider } = useTranslation("evidence-connectors");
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
    const interval = window.setInterval(onFocus, 15_000);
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
        <Page type="connection" {...GITHUB_HEADER}>
          <WorkspacePending view="github" />
        </Page>
      );
    case "error":
      return (
        <Page type="connection" {...GITHUB_HEADER} actions={null}>
          <PageFailure
            kind="load"
            headingLevel={2}
            title={tProvider("providers.github.couldNotLoadGitHubConnection")}
            onRetry={refresh}
          />
        </Page>
      );
    case "ready": {
      const refreshNotice = state.refreshError ? (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.github.couldNotRefreshGitHubConnection")}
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
