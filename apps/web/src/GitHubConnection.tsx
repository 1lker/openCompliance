import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError } from "./api";
import { EvidenceSignIn } from "./EvidenceAccess";
import { evidenceHref } from "./WorkspaceOverview";

const connectorPath = "/api/connectors/github";
const maxPullRequestNumber = 4_294_967_295;

type ConfiguredConnection = { configured: true; workspaceId: string; repository: string };
type Connection = ConfiguredConnection | { configured: false };
type AccessFailure = "sign_in" | "denied";
type State =
  | { kind: "loading" | "error" | AccessFailure }
  | { kind: "ready"; connection: Connection };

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
    || !("configured" in payload) || typeof payload.configured !== "boolean") {
    throw new Error("Invalid GitHub connection");
  }
  if (!payload.configured) return { configured: false };
  if (!("repository" in payload) || typeof payload.repository !== "string"
    || !/^[\w.-]+\/[\w.-]+$/.test(payload.repository)) {
    throw new Error("Invalid configured repository");
  }
  return { configured: true, workspaceId: payload.workspaceId, repository: payload.repository };
}

function CapturePullRequest({
  connection,
  onAccessFailure,
}: {
  connection: ConfiguredConnection;
  onAccessFailure: (failure: AccessFailure) => void;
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
    if (submitting.current || !valid) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      const payload = await connectorRequest(`${connectorPath}/capture`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: connection.workspaceId, pullRequest }),
      });
      if (typeof payload !== "object" || payload === null
        || !("checkId" in payload) || typeof payload.checkId !== "string" || !payload.checkId) {
        throw new Error("Invalid captured check");
      }
      window.location.assign(evidenceHref(payload.checkId));
    } catch (failure) {
      const denied = accessFailure(failure);
      if (denied) onAccessFailure(denied);
      else setError("Could not record this pull request. Try again.");
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)}>
      <VStack gap={4} maxWidth="26rem">
        <MetadataList label={{ position: "top" }}>
          <MetadataListItem label="Repository">
            <Code style={{ overflowWrap: "anywhere" }}>{connection.repository}</Code>
          </MetadataListItem>
        </MetadataList>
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

  function refresh() {
    setState({ kind: "loading" });
    setAttempt((value) => value + 1);
  }

  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]);

    void loadConnection(signal).then(
      (connection) => {
        if (!controller.signal.aborted) setState({ kind: "ready", connection });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setState({ kind: accessFailure(error) ?? "error" });
      },
    );
    return () => controller.abort();
  }, [attempt]);

  switch (state.kind) {
    case "loading":
      return (
        <HStack justify="center" paddingBlock={8}>
          <Spinner label="Loading GitHub connection" />
        </HStack>
      );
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
        ? <CapturePullRequest connection={state.connection} onAccessFailure={(kind) => setState({ kind })} />
        : (
          <EmptyState
            title="GitHub connection required"
            description="Configure a GitHub App installation and repository in your deployment to record pull requests."
            headingLevel={2}
          />
        );
  }
}
