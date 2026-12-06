import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { bounded } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckTimestamp } from "../WorkspaceOverview";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { readRecordedCoverage, type RecordedCoverage } from "./recordedCoverage";
import { collectionFailureMessage } from "./verification";

type LoadedCoverage = { result: RecordedCoverage; loadedAt: string };

type State =
  | { kind: "loading"; previous?: LoadedCoverage }
  | { kind: "error"; previous?: LoadedCoverage }
  | { kind: "unavailable" }
  | { kind: "ready"; result: RecordedCoverage; loadedAt: string };

const SKELETON_STRIP_ITEMS = [0, 1, 2, 3, 4];
const SKELETON_WINDOW_ITEMS = [0, 1, 2, 3];
const WINDOW_HEADING_ID = "recorded-github-coverage-window-heading";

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

function matchesScope(loaded: LoadedCoverage | undefined, access: WorkspaceAccess): LoadedCoverage | undefined {
  if (
    loaded &&
    loaded.result.workspaceId === access.workspaceId &&
    loaded.result.memberId === access.memberId &&
    access.role === "operator"
  ) {
    return loaded;
  }
  return undefined;
}

/** First-load placeholder matching the five-fact strip and collection window section. */
function CoverageSkeleton({ narrow }: { narrow: boolean }) {
  const renderFacts = (items: readonly number[]) => {
    const cells = items.map((item) => (
      <VStack key={item} gap={1}>
        <Skeleton width={narrow ? "35%" : "calc(var(--spacing-12) * 1.5)"} height="var(--spacing-3)" radius={1} />
        <Skeleton width={narrow ? "70%" : "calc(var(--spacing-12) * 2.5)"} height="var(--spacing-4)" radius={1} />
      </VStack>
    ));
    return narrow ? <VStack gap={3}>{cells}</VStack> : <HStack gap={4} wrap="wrap">{cells}</HStack>;
  };

  return (
    <Panel aria-busy="true">
      <VisuallyHidden role="status">Loading recorded GitHub coverage</VisuallyHidden>
      <VStack gap={4} aria-hidden="true">
        {renderFacts(SKELETON_STRIP_ITEMS)}
        <Divider />
        <VStack gap={3}>
          <Skeleton width={narrow ? "55%" : "calc(var(--spacing-12) * 3)"} height="var(--spacing-5)" radius={1} />
          {renderFacts(SKELETON_WINDOW_ITEMS)}
        </VStack>
      </VStack>
    </Panel>
  );
}

function CoverageFacts({
  result,
  refreshing,
  narrow,
}: {
  result: RecordedCoverage;
  refreshing: boolean;
  narrow: boolean;
}) {
  const { cadence, coverage, lastVerifiedAt, freshness, repository, scopeStatus } = result;
  const items = (
    <>
      <MetadataListItem label="Connection scope">
        <VStack gap={0.5}>
          <Text>{scopeLabels[scopeStatus]}</Text>
          {scopeStatus !== "not_configured" && (
            <Text type="supporting" color="secondary">
              {lastVerifiedAt ? (
                <>
                  Verified <CheckTimestamp value={lastVerifiedAt} />
                </>
              ) : (
                "No verification recorded."
              )}
            </Text>
          )}
        </VStack>
      </MetadataListItem>
      {repository && (
        <MetadataListItem label="Repository">
          <Text className="oc-machine-text overview-code-wrap">{repository}</Text>
        </MetadataListItem>
      )}
      {coverage && (
        <>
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
    </>
  );

  return narrow ? (
    <MetadataList label={{ position: "top" }} aria-busy={refreshing}>
      {items}
    </MetadataList>
  ) : (
    <MetadataList orientation="horizontal" label={{ position: "top" }} columns="multi" aria-busy={refreshing}>
      {items}
    </MetadataList>
  );
}

function CollectionWindowSection({
  coverage,
  refreshing,
  narrow,
}: {
  coverage: NonNullable<RecordedCoverage["coverage"]>;
  refreshing: boolean;
  narrow: boolean;
}) {
  const last = coverage.lastWindow;
  const items = (
    <>
      <MetadataListItem label="Window status">
        {last ? (
          <VStack gap={0.5}>
            <Text>{last.complete ? "Complete" : "Incomplete"}</Text>
            <Text type="supporting" color="secondary">
              {last.captured !== null
                ? `${last.captured} pull ${last.captured === 1 ? "request" : "requests"} captured`
                : collectionFailureMessage(last.reason)}
            </Text>
          </VStack>
        ) : (
          "No collection window recorded."
        )}
      </MetadataListItem>
      {last && (
        <MetadataListItem label="Window range">
          From <CheckTimestamp value={last.from} /> until <CheckTimestamp value={last.until} /> (exclusive)
        </MetadataListItem>
      )}
      {last && (
        <MetadataListItem label="Recorded">
          <CheckTimestamp value={last.recordedAt} />
        </MetadataListItem>
      )}
      <MetadataListItem label="Last complete horizon">
        {coverage.checkpoint ? (
          <>
            <CheckTimestamp value={coverage.checkpoint} /> (exclusive)
          </>
        ) : (
          "No complete horizon recorded."
        )}
      </MetadataListItem>
    </>
  );

  return (
    <VStack as="section" gap={3} aria-labelledby={WINDOW_HEADING_ID}>
      <Heading level={3} id={WINDOW_HEADING_ID}>
        Latest collection window
      </Heading>
      {narrow ? (
        <MetadataList label={{ position: "top" }} aria-busy={refreshing}>
          {items}
        </MetadataList>
      ) : (
        <MetadataList orientation="horizontal" label={{ position: "top" }} columns="multi" aria-busy={refreshing}>
          {items}
        </MetadataList>
      )}
    </VStack>
  );
}

export default function RecordedGitHubCoverage({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const [state, setState] = useState<State>({ kind: "loading" });
  const pending = useRef<AbortController | null>(null);
  const refreshButton = useRef<HTMLButtonElement>(null);
  const current: LoadedCoverage | undefined =
    state.kind === "ready"
      ? { result: state.result, loadedAt: state.loadedAt }
      : state.kind === "loading" || state.kind === "error"
        ? state.previous
        : undefined;
  const scoped = matchesScope(current, access);
  const coverage = scoped?.result;
  const loadedAt = scoped?.loadedAt;

  const load = useCallback(
    (keepPrevious = false) => {
      pending.current?.abort();
      const controller = new AbortController();
      pending.current = controller;
      const signal = controller.signal;
      setState((previous) => {
        const carried: LoadedCoverage | undefined = keepPrevious
          ? previous.kind === "ready"
            ? { result: previous.result, loadedAt: previous.loadedAt }
            : previous.kind === "loading" || previous.kind === "error"
              ? previous.previous
              : undefined
          : undefined;
        return { kind: "loading", previous: matchesScope(carried, access) };
      });
      void readRecordedCoverage(access, bounded(signal))
        .then(
          (nextResult) => {
            if (!signal.aborted) {
              setState({ kind: "ready", result: nextResult, loadedAt: new Date().toISOString() });
            }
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
              setState((previous) => ({
                kind: "error",
                previous: previous.kind === "loading" ? matchesScope(previous.previous, access) : undefined,
              }));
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

  const links = (
    <>
      {!lacksViewCapability(access, "github") && (
        <Link href={workspaceHref("github")} hasUnderline>
          GitHub connection
        </Link>
      )}
      <Link href="#github-schedule-heading" hasUnderline>
        GitHub schedule
      </Link>
    </>
  );
  const refreshAction = (
    <Button
      ref={refreshButton}
      label="Refresh recorded coverage"
      variant="secondary"
      width={narrow ? "100%" : undefined}
      isLoading={state.kind === "loading" && Boolean(coverage)}
      isDisabled={state.kind === "loading"}
      onClick={() => load(true)}
    />
  );

  return (
    <Region
      title="Recorded GitHub coverage"
      mark={{ kind: "connector", id: "github" }}
      headingId="recorded-github-coverage-heading"
      isFocusTarget
      meta={coverage ? <>As of <CheckTimestamp value={coverage.asOf} /></> : undefined}
      actions={narrow ? <HStack gap={3} wrap="wrap" vAlign="center">{links}</HStack> : <>{links}{refreshAction}</>}
    >
      {narrow && <VStack gap={2}>{refreshAction}</VStack>}
      {state.kind === "loading" && !coverage && <CoverageSkeleton narrow={narrow} />}
      {state.kind === "unavailable" && (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={3}>Recorded GitHub coverage unavailable</Heading>}
        />
      )}
      {state.kind === "error" && (
        coverage ? (
          <Banner
            status="warning"
            role="alert"
            title={<Heading level={3}>Could not refresh recorded GitHub coverage</Heading>}
            description={
              loadedAt ? <>Showing coverage loaded <CheckTimestamp value={loadedAt} />.</> : undefined
            }
            endContent={
              <Button
                label="Retry"
                variant="secondary"
                onClick={() => {
                  refreshButton.current?.focus();
                  load(true);
                }}
              />
            }
          />
        ) : (
          <Banner
            status="error"
            role="alert"
            title={<Heading level={3}>Could not load recorded GitHub coverage</Heading>}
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
        )
      )}
      {coverage && (
        <Panel>
          <VStack gap={4}>
            <CoverageFacts result={coverage} refreshing={state.kind === "loading"} narrow={narrow} />
            {coverage.coverage && (
              <>
                <Divider />
                <CollectionWindowSection
                  coverage={coverage.coverage}
                  refreshing={state.kind === "loading"}
                  narrow={narrow}
                />
              </>
            )}
          </VStack>
        </Panel>
      )}
    </Region>
  );
}
