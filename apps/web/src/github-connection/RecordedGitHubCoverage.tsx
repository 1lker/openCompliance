import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import { readRecordedCoverage, type RecordedCoverage } from "./recordedCoverage";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { collectionFailureMessage } from "./verification";
import { workspaceHref } from "../routes/paths";
import { lacksViewCapability } from "../workspace-session/capabilities";

type State =
  | { kind: "loading"; previous?: RecordedCoverage }
  | { kind: "error" | "unavailable" }
  | { kind: "ready"; result: RecordedCoverage };

const scopeLabels: Record<RecordedCoverage["scopeStatus"], string> = {
  not_configured: "Not configured",
  unverified: "Unverified",
  recorded: "Recorded",
};
const freshnessLabels: Record<RecordedCoverage["freshness"], string> = {
  unknown: "Unknown",
  unscheduled: "Unscheduled",
  current: "Current",
  stale: "Stale",
};

function CoverageFacts({ result, refreshing }: { result: RecordedCoverage; refreshing: boolean }) {
  const { asOf, cadence, coverage, lastVerifiedAt, freshness, repository, scopeStatus } = result;
  const last = coverage?.lastWindow;
  return (
    <MetadataList label={{ position: "top" }} columns="multi" aria-busy={refreshing}>
      <MetadataListItem label="Connection scope">{scopeLabels[scopeStatus]}</MetadataListItem>
      {repository && (
        <MetadataListItem label="Repository">
          <Code className="overview-code-wrap">{repository}</Code>
        </MetadataListItem>
      )}
      {scopeStatus !== "not_configured" && (
        <MetadataListItem label="Last verified">
          {lastVerifiedAt ? <CheckTimestamp value={lastVerifiedAt} /> : "No verification recorded."}
        </MetadataListItem>
      )}
      {coverage && (
        <>
          <MetadataListItem label="Latest collection window">
            {last ? (
              <VStack gap={1}>
                <Text as="p" weight="semibold">
                  {last.complete ? "Complete" : "Incomplete"}
                </Text>
                <Text as="p">
                  From <CheckTimestamp value={last.from} /> until <CheckTimestamp value={last.until} /> (exclusive)
                </Text>
                <Text as="p" type="supporting">
                  Recorded <CheckTimestamp value={last.recordedAt} />
                </Text>
                {last.captured !== null ? (
                  <Text as="p">
                    {last.captured} pull {last.captured === 1 ? "request" : "requests"} captured
                  </Text>
                ) : (
                  <Text as="p">{collectionFailureMessage(last.reason)}</Text>
                )}
              </VStack>
            ) : (
              "No collection window recorded."
            )}
          </MetadataListItem>
          <MetadataListItem label="Last complete horizon">
            {coverage.checkpoint ? (
              <>
                <CheckTimestamp value={coverage.checkpoint} /> (exclusive)
              </>
            ) : (
              "No complete horizon recorded."
            )}
          </MetadataListItem>
          <MetadataListItem label="Coverage freshness">{freshnessLabels[freshness]}</MetadataListItem>
          <MetadataListItem label="Collection cadence">
            {cadence
              ? `Every ${cadence.intervalHours} ${cadence.intervalHours === 1 ? "hour" : "hours"}`
              : "No enabled schedule for this scope."}
          </MetadataListItem>
          {cadence && (
            <MetadataListItem label="Next scheduled delivery">
              <CheckTimestamp value={cadence.nextDueAt} />
            </MetadataListItem>
          )}
        </>
      )}
      <MetadataListItem label="As of">
        <CheckTimestamp value={asOf} />
      </MetadataListItem>
    </MetadataList>
  );
}

export default function RecordedGitHubCoverage({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const pending = useRef<AbortController | null>(null);
  const refreshButton = useRef<HTMLButtonElement>(null);
  const result =
    state.kind === "ready"
      ? state.result
      : state.kind === "loading"
        ? state.previous
        : undefined;
  const coverage =
    result?.workspaceId === access.workspaceId &&
    result.memberId === access.memberId &&
    access.role === "operator"
      ? result
      : undefined;

  const load = useCallback(
    (background = false) => {
      pending.current?.abort();
      const controller = new AbortController();
      pending.current = controller;
      const signal = controller.signal;
      setState((previous) => ({
        kind: "loading",
        previous: background
          ? previous.kind === "ready"
            ? previous.result
            : previous.kind === "loading"
              ? previous.previous
              : undefined
          : undefined,
      }));
      void readRecordedCoverage(access, bounded(signal))
        .then(
          (nextResult) => {
            if (!signal.aborted) setState({ kind: "ready", result: nextResult });
          },
          (failure: unknown) => {
            if (signal.aborted) return;
            if (
              failure instanceof ControlScopeError ||
              (failure instanceof ApiError && [401, 403, 404].includes(failure.status))
            ) {
              setState({ kind: "unavailable" });
              if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
                onAccessChange(failure);
              }
            } else {
              setState({ kind: "error" });
            }
          },
        )
        .finally(() => {
          if (pending.current === controller) pending.current = null;
        });
    },
    [access, onAccessChange],
  );

  useLayoutEffect(() => {
    load();
    const onVisible = () => {
      if (!document.hidden) load(true);
    };
    window.addEventListener("focus", onVisible);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      pending.current?.abort();
      window.removeEventListener("focus", onVisible);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [load]);

  // A connection that is not set up has no coverage to show; the GitHub connection page says how to set it up.
  if (coverage?.scopeStatus === "not_configured") return null;

  return (
    <Region
      title="Recorded GitHub coverage"
      mark={{ kind: "connector", id: "github" }}
      headingId="recorded-github-coverage-heading"
      isFocusTarget
      actions={
        <>
          {!lacksViewCapability(access, "github") && (
            <Link href={workspaceHref("github")} hasUnderline>
              GitHub connection
            </Link>
          )}
          <Link href="#github-schedule-heading" hasUnderline>
            GitHub schedule
          </Link>
          <Button
            ref={refreshButton}
            label="Refresh recorded coverage"
            variant="secondary"
            isLoading={state.kind === "loading"}
            onClick={() => load()}
          />
        </>
      }
    >
      {state.kind === "loading" && !coverage && <Spinner label="Loading recorded GitHub coverage" />}
      {state.kind === "unavailable" && (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={3}>Recorded GitHub coverage unavailable</Heading>}
          description="Recorded GitHub coverage is not available for this scope."
        />
      )}
      {state.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={3}>Could not load recorded GitHub coverage</Heading>}
          description="The recorded coverage could not be read. Try again."
          endContent={
            <Button
              label="Retry"
              variant="secondary"
              onClick={() => {
                refreshButton.current?.focus();
                load();
              }}
            />
          }
        />
      )}
      {coverage && (
        <Panel>
          <CoverageFacts result={coverage} refreshing={state.kind === "loading"} />
        </Panel>
      )}
    </Region>
  );
}
