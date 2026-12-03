import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError } from "./api";
import { EvidenceSignIn } from "./EvidenceAccess";
import ConnectionVerification from "./github-connection/ConnectionVerification";
import GitHubWindow from "./GitHubWindow";
import { evidenceHref } from "./WorkspaceOverview";
import { WorkspacePending } from "./WorkspaceFeedback";
import { views } from "./workspace-nav";

const connectorPath = "/api/connectors/github";
const maxPullRequestNumber = 4_294_967_295;

type ConnectionScope = { workspaceId: string; memberId: string };
type ConfiguredConnection = ConnectionScope & { configured: true; repository: string };
type Connection = ConfiguredConnection | (ConnectionScope & { configured: false });
type AccessFailure = "sign_in" | "denied";
type State =
  | { kind: "loading" | "error" | AccessFailure }
  | { kind: "ready"; connection: Connection; signal: AbortSignal };

function accessFailure(error: unknown): AccessFailure | undefined {
  if (error instanceof ApiError && error.status === 401) return "sign_in";
  if (error instanceof ApiError && error.status === 403) return "denied";
}

async function connectorRequest(path: string, options: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  if (!response.ok) throw new ApiError(response.status);
  return response.json();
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
  if (!("repository" in payload) || typeof payload.repository !== "string"
    || !/^[\w.-]+\/[\w.-]+$/.test(payload.repository)) {
    throw new Error("Invalid configured repository");
  }
  return { ...scope, configured: true, repository: payload.repository };
}

function sameConnection(previous: Connection | undefined, next: Connection) {
  return previous?.workspaceId === next.workspaceId && previous.memberId === next.memberId
    && previous.configured === next.configured
    && (!previous.configured || (next.configured && previous.repository === next.repository));
}

function CapturePullRequest({
  connection,
  signal,
  onAccessFailure,
}: {
  connection: ConfiguredConnection;
  signal: AbortSignal;
  onAccessFailure: (error: unknown) => boolean;
}) {
  const [number, setNumber] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const value = number.trim();
  const pullRequest = Number(value);
  const valid = /^[0-9]+$/.test(value) && pullRequest > 0 && pullRequest <= maxPullRequestNumber;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (signal.aborted || submitting.current || !valid) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      const payload = await connectorRequest(`${connectorPath}/capture`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: connection.workspaceId, pullRequest }),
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
      if (!onAccessFailure(failure)) setError("Could not record this pull request. Try again.");
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <VStack gap={4}>
        <Heading level={2}>Single pull request</Heading>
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
        {error && <Text as="p" role="alert">{error}</Text>}
        <Button type="submit" label="Record pull request" isLoading={busy} isDisabled={!valid} />
      </VStack>
    </form>
  );
}

export default function GitHubConnection() {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const lifetime = useRef<AbortController | null>(null);

  function refresh() {
    lifetime.current?.abort();
    setState({ kind: "loading" });
    setAttempt((value) => value + 1);
  }

  function handleAccessFailure(error: unknown) {
    const kind = accessFailure(error);
    if (!kind) return false;
    lifetime.current?.abort();
    setState({ kind });
    return true;
  }

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    let current: Connection | undefined;
    let capture: AbortController | undefined;
    let checking = false;

    async function revalidate() {
      if (controller.signal.aborted || checking) return;
      checking = true;
      try {
        const connection = await loadConnection(
          AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]),
        );
        if (controller.signal.aborted || sameConnection(current, connection)) return;
        capture?.abort();
        capture = new AbortController();
        current = connection;
        setState({
          kind: "ready",
          connection,
          signal: AbortSignal.any([controller.signal, capture.signal]),
        });
      } catch (error) {
        if (controller.signal.aborted) return;
        controller.abort();
        setState({ kind: accessFailure(error) ?? "error" });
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
    case "sign_in":
      return <EvidenceSignIn onSuccess={refresh} />;
    case "denied":
      return (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>GitHub access unavailable</Heading>}
          description="Only workspace operators can record GitHub evidence."
        />
      );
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
          <VStack
            key={JSON.stringify([state.connection.workspaceId, state.connection.memberId, state.connection.repository])}
            gap={6}
            maxWidth="26rem"
            style={{ overflowWrap: "anywhere" }}
          >
            <MetadataList label={{ position: "top" }}>
              <MetadataListItem label="Repository">
                <Code>{state.connection.repository}</Code>
              </MetadataListItem>
            </MetadataList>
            <HStack><Button label="Manage connectors" variant="secondary" href={views.connectors.href} /></HStack>
            <ConnectionVerification
              scope={state.connection}
              signal={state.signal}
              onAccessFailure={handleAccessFailure}
            />
            <Divider />
            <CapturePullRequest
              connection={state.connection}
              signal={state.signal}
              onAccessFailure={handleAccessFailure}
            />
            <Divider />
            <GitHubWindow
              workspaceId={state.connection.workspaceId}
              memberId={state.connection.memberId}
              signal={state.signal}
              onAccessFailure={handleAccessFailure}
            />
          </VStack>
        )
        : (
          <EmptyState
            title="GitHub connection required"
            description="Configure a GitHub App installation and repository in your deployment to record pull requests."
            headingLevel={2}
          />
        );
  }
}
