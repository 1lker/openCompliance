import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, type WorkspaceAccess } from "./api";
import { collectionBlock, CollectionNotice, collectionRefusals } from "./connectors/CollectionNotice";
import { ConnectionFacts } from "./connectors/ConnectionFacts";
import { ConnectionStateText } from "./connectors/ConnectionStateText";
import { loadInventory, type Connector } from "./connectors/transport";
import { ControlApiError } from "./controls/transport";
import ConnectionVerification from "./github-connection/ConnectionVerification";
import CreateGitHubApp from "./github-connection/CreateGitHubApp";
import GitHubRepositories from "./github-connection/GitHubRepositories";
import { connectorRequest } from "./github-connection/request";
import {
  repositoryTarget,
  RepositorySelect,
  selectedRepositories,
  type SelectedRepository,
} from "./github-connection/RepositorySelect";
import SettingsTests from "./github-connection/SettingsTests";
import { useRepositories } from "./github-connection/useRepositories";
import { useSettingsTests } from "./github-connection/useSettingsTests";
import GitHubWindow from "./GitHubWindow";
import { evidenceHref } from "./WorkspaceOverview";
import { DateText } from "./ui/DateText";
import { NotSetUp } from "./ui/NotSetUp";
import { PageHeaderActions } from "./ui/PageHeader";
import { WorkspacePending } from "./WorkspaceFeedback";
import { views } from "./workspace-nav";
import { useWorkspaceRoute } from "./routes/workspaceRouteContext";

const connectorPath = "/api/connectors/github";
const maxPullRequestNumber = 4_294_967_295;

type ConnectionScope = { workspaceId: string; memberId: string };
/** `repository` is the deployment's own repository; a deployment that names none leaves it out. */
type ConfiguredConnection = ConnectionScope & { configured: true; repository?: string };
type Connection = ConfiguredConnection | (ConnectionScope & { configured: false });
type State =
  | { kind: "loading" | "error" }
  | { kind: "ready"; connection: Connection; connector: Connector | undefined; signal: AbortSignal };

/** A signed-out or refused read: the session's own sign-in and refusal path answers it. */
function accessFailure(error: unknown): ApiError | undefined {
  if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return error;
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
  if (typeof payload !== "object" || payload === null
    || !("workspaceId" in payload) || typeof payload.workspaceId !== "string" || !payload.workspaceId
    || !("memberId" in payload) || typeof payload.memberId !== "string" || !payload.memberId
    || !("configured" in payload) || typeof payload.configured !== "boolean") {
    throw new Error("Invalid GitHub connection");
  }
  const scope = { workspaceId: payload.workspaceId, memberId: payload.memberId };
  if (!payload.configured) return { ...scope, configured: false };
  const repository = "repository" in payload ? payload.repository : undefined;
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
    ]);
  return facts(previous) === facts(next);
}

function sameConnection(previous: Connection | undefined, next: Connection) {
  return previous?.workspaceId === next.workspaceId && previous.memberId === next.memberId
    && previous.configured === next.configured
    && (!previous.configured || (next.configured && previous.repository === next.repository));
}

function captureError(failure: unknown) {
  const code = failure instanceof ControlApiError ? failure.code : undefined;
  return (code && collectionRefusals.get(code)) || "Could not record this pull request. Try again.";
}

function CapturePullRequest({
  connection,
  signal,
  blocked,
  selected,
  onAccessFailure,
}: {
  connection: ConfiguredConnection;
  signal: AbortSignal;
  blocked: boolean;
  selected: SelectedRepository[];
  onAccessFailure: (error: unknown) => boolean;
}) {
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
      if (typeof payload !== "object" || payload === null
        || !("checkId" in payload) || typeof payload.checkId !== "string" || !payload.checkId) {
        throw new Error("Invalid captured check");
      }
      window.location.assign(evidenceHref(payload.checkId));
    } catch (failure) {
      if (signal.aborted) return;
      if (!onAccessFailure(failure)) setError(captureError(failure));
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <VStack gap={4}>
        <Heading level={2}>Single pull request</Heading>
        <RepositorySelect selected={selected} value={chosen} onChange={setChosen} isDisabled={busy} />
        <TextInput
          label="Pull request number"
          type="text"
          inputMode="numeric"
          enterKeyHint="go"
          isRequired
          isDisabled={busy}
          value={number}
          onChange={setNumber}
        />
        {error && <Banner status="error" role="alert" title={error} />}
        <Button type="submit" label="Record pull request" isLoading={busy} isDisabled={!valid || blocked} />
      </VStack>
    </form>
  );
}

function ConfiguredView({
  connection,
  connector,
  signal,
  onAccessFailure,
}: {
  connection: ConfiguredConnection;
  connector: Connector | undefined;
  signal: AbortSignal;
  onAccessFailure: (error: unknown) => boolean;
}) {
  const repositories = useRepositories(connection, signal, onAccessFailure);
  const settingsTests = useSettingsTests(connection, signal, onAccessFailure);
  const selected = selectedRepositories(repositories.state);
  // The deployment's configured repository is read only until a repository is decided.
  const bootstrapRead = repositories.state.kind === "ready"
    && repositories.state.report.repositories.every((repository) => repository.decision === null);
  const blocked = collectionBlock(connector) !== undefined;
  return (
    <VStack gap={6} style={{ overflowWrap: "anywhere" }}>
      <PageHeaderActions>
        <MoreMenu label="More GitHub connection actions" size="lg" alignment="end"
          items={[{ label: "Manage connectors", href: views.connectors.href }]} />
      </PageHeaderActions>
      {connector && collectionBlock(connector) && (
        <VStack maxWidth="26rem"><CollectionNotice connector={connector} /></VStack>
      )}
      {((connector && connector.collection !== "disconnected") || (connection.repository && bootstrapRead)) && (
        <ConnectionFacts>
          {connector && connector.collection !== "disconnected" && (
            <>
              <MetadataListItem label="Connection">
                <ConnectionStateText connector={connector} />
              </MetadataListItem>
              <MetadataListItem label="Last complete run">
                {connector.lastCompleteRunAt ? <DateText value={connector.lastCompleteRunAt} withTime /> : "None yet"}
              </MetadataListItem>
            </>
          )}
          {connection.repository && bootstrapRead && (
            <MetadataListItem label="Repository">
              <Code>{connection.repository}</Code>
            </MetadataListItem>
          )}
        </ConnectionFacts>
      )}
      <GitHubRepositories scope={connection} repositories={repositories} onAccessFailure={onAccessFailure} />
      <SettingsTests tests={settingsTests} />
      <VStack gap={6} maxWidth="26rem">
        <ConnectionVerification scope={connection} signal={signal} onAccessFailure={onAccessFailure} />
        <Divider />
        <CapturePullRequest
          connection={connection}
          signal={signal}
          blocked={blocked}
          selected={selected}
          onAccessFailure={onAccessFailure}
        />
        <Divider />
        <GitHubWindow
          workspaceId={connection.workspaceId}
          memberId={connection.memberId}
          signal={signal}
          blocked={blocked}
          repositories={selected}
          onAccessFailure={onAccessFailure}
        />
      </VStack>
    </VStack>
  );
}

export default function GitHubConnection() {
  const { onAccessChange } = useWorkspaceRoute();
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const lifetime = useRef<AbortController | null>(null);

  function refresh() {
    lifetime.current?.abort();
    setState({ kind: "loading" });
    setAttempt((value) => value + 1);
  }

  const handleAccessFailure = useCallback((error: unknown) => {
    const refused = accessFailure(error);
    if (!refused) return false;
    lifetime.current?.abort();
    onAccessChangeRef.current(refused);
    return true;
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    let current: Connection | undefined;
    let currentConnector: Connector | undefined;
    let capture: AbortController | undefined;
    let checking = false;

    async function revalidate() {
      if (controller.signal.aborted || checking) return;
      checking = true;
      try {
        const connection = await loadConnection(
          AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]),
        );
        const unchanged = sameConnection(current, connection);
        const connector = connection.configured
          ? await loadGitHubConnector(
            connection,
            AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]),
            unchanged ? currentConnector : undefined,
          )
          : undefined;
        if (controller.signal.aborted) return;
        if (unchanged && sameConnector(currentConnector, connector)) return;
        currentConnector = connector;
        if (unchanged) {
          setState((state) => (state.kind === "ready" ? { ...state, connector } : state));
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
        });
      } catch (error) {
        if (controller.signal.aborted) return;
        controller.abort();
        const refused = accessFailure(error);
        if (refused) onAccessChangeRef.current(refused);
        else setState({ kind: "error" });
      } finally {
        checking = false;
      }
    }

    const onFocus = () => void revalidate();
    const onVisible = () => {
      if (!document.hidden) onFocus();
    };
    const interval = window.setInterval(onFocus, 15_000);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisible);
    onFocus();
    return () => {
      controller.abort();
      window.clearInterval(interval);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [attempt]);

  switch (state.kind) {
    case "loading":
      return <WorkspacePending view="github" />;
    case "error":
      return (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load GitHub connection</Heading>}
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      );
    case "ready":
      return state.connection.configured
        ? (
          <ConfiguredView
            key={JSON.stringify([state.connection.workspaceId, state.connection.memberId, state.connection.repository ?? null])}
            connection={state.connection}
            connector={state.connector}
            signal={state.signal}
            onAccessFailure={handleAccessFailure}
          />
        )
        : (
          <VStack gap={4} maxWidth="40rem">
            <NotSetUp
              capability="GitHub connection"
              consequence="Pull request approvals and repository settings cannot be tested until a GitHub App is connected. Create the App from this page, then the server administrator adds its settings."
              access={{ workspaceId: state.connection.workspaceId, memberId: state.connection.memberId, role: "operator" }}
            />
            <CreateGitHubApp scope={state.connection} onAccessFailure={handleAccessFailure} />
          </VStack>
        );
  }
}
