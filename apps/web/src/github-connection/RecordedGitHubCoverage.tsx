import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack, Facts, MachineText, PageFailure, Region, TightStack } from "../ui/layout";
import { ConnectionSkeletonBody, PendingBox } from "../ui/states/PageSkeleton";
import { CheckTimestamp } from "../WorkspaceOverview";
import { LoadedAt, metaLine, useHomeRead } from "../home/homeReads";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { readRecordedCoverage, type RecordedCoverage } from "./recordedCoverage";
import { collectionFailureMessage } from "./verification";

type LoadedCoverage = { result: RecordedCoverage; loadedAt: string };

type State =
  | { kind: "loading"; previous?: LoadedCoverage }
  | { kind: "error"; previous?: LoadedCoverage }
  | { kind: "unavailable" }
  | { kind: "ready"; result: RecordedCoverage; loadedAt: string };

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

function CoverageFacts({ result }: { result: RecordedCoverage }) {
  const { cadence, coverage, lastVerifiedAt, freshness, repository, scopeStatus } = result;
  return (
    <Facts>
      <MetadataListItem label="Connection scope">
        <TightStack>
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
        </TightStack>
      </MetadataListItem>
      {repository && (
        <MetadataListItem label="Repository">
          <MachineText>{repository}</MachineText>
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
    </Facts>
  );
}

function CollectionWindowSection({
  coverage,
}: {
  coverage: NonNullable<RecordedCoverage["coverage"]>;
}) {
  const last = coverage.lastWindow;
  return (
    <Region level={3} title="Latest collection window" headingId={WINDOW_HEADING_ID}>
      <Facts>
        <MetadataListItem label="Window status">
          {last ? (
            <TightStack>
              <Text>{last.complete ? "Complete" : "Incomplete"}</Text>
              <Text type="supporting" color="secondary">
                {last.captured !== null
                  ? `${last.captured} pull ${last.captured === 1 ? "request" : "requests"} captured`
                  : collectionFailureMessage(last.reason)}
              </Text>
            </TightStack>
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
      </Facts>
    </Region>
  );
}

/**
 * `home` reports a failed read to Home's one banner; `connector` is the GitHub page, which has no such banner, so the
 * region carries its own failure and has no link back to the page it is on.
 */
export default function RecordedGitHubCoverage({
  access,
  onAccessChange,
  placement = "home",
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  placement?: "home" | "connector";
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const pending = useRef<AbortController | null>(null);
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
      void readRecordedCoverage(access, withRequestTimeout(signal))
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
              if (isAuthError(failure)) {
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

  // On Home a failed read is the page's one banner; its Retry reads the coverage again and this section keeps what it showed.
  const failedRead = state.kind === "error";
  const retryRead = useCallback(() => load(true), [load]);
  useHomeRead("githubCoverage", { failed: failedRead, hasResult: Boolean(coverage), retry: retryRead });

  // A connection that is not set up has no coverage to show; the GitHub connection page says how to set it up.
  if (coverage?.scopeStatus === "not_configured") return null;

  const links = (
    <>
      {placement === "home" && !lacksViewCapability(access, "github") && (
        <Link href={workspaceHref("github")} hasUnderline>
          GitHub connection
        </Link>
      )}
      {placement === "home" ? (
        <Link href="#github-schedule-heading" hasUnderline>
          GitHub schedule
        </Link>
      ) : (
        <Link href="#github-runs-heading" hasUnderline>
          Run history
        </Link>
      )}
    </>
  );
  const refreshAction = (
    <Button
      label="Refresh recorded coverage"
      variant="secondary"
      isLoading={state.kind === "loading" && Boolean(coverage)}
      isDisabled={state.kind === "loading"}
      onClick={() => load(true)}
    />
  );

  return (
    <Region
      title="Recorded GitHub coverage"
      mark={placement === "home" ? { kind: "connector", id: "github" } : undefined}
      headingId="recorded-github-coverage-heading"
      isFocusTarget
      meta={coverage && metaLine([
        <>As of <CheckTimestamp value={coverage.asOf} /></>,
        placement === "home" && failedRead && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<>{links}{refreshAction}</>}
    >
      {state.kind === "loading" && !coverage && (
        <PendingBox label="Loading recorded GitHub coverage">
          <ConnectionSkeletonBody />
        </PendingBox>
      )}
      {state.kind === "unavailable" && (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={3}>Recorded GitHub coverage unavailable</Heading>}
        />
      )}
      {failedRead && !coverage && (
        placement === "connector"
          ? <PageFailure kind="load" title="Could not load the recorded GitHub coverage" onRetry={retryRead} />
          : <Text color="secondary">Not available</Text>
      )}
      {failedRead && coverage && placement === "connector" && (
        <PageFailure
          kind="refresh"
          title="Could not refresh the recorded GitHub coverage"
          loadedAt={loadedAt}
          onRetry={retryRead}
        />
      )}
      {coverage && (
        <ContentStack aria-busy={state.kind === "loading"}>
          <CoverageFacts result={coverage} />
          {coverage.coverage && (
            <>
              <Divider />
              <CollectionWindowSection coverage={coverage.coverage} />
            </>
          )}
        </ContentStack>
      )}
    </Region>
  );
}
