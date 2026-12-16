import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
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
import { TextLink } from "../ui/layout/TextLink";

type LoadedCoverage = { result: RecordedCoverage; loadedAt: string };

type State =
  | { kind: "loading"; previous?: LoadedCoverage }
  | { kind: "error"; previous?: LoadedCoverage }
  | { kind: "unavailable" }
  | { kind: "ready"; result: RecordedCoverage; loadedAt: string };

const WINDOW_HEADING_ID = "recorded-github-coverage-window-heading";

const scopeLabels: Record<RecordedCoverage["scopeStatus"], string> = {
  get not_configured() { return connectorText("providers.github.notConfigured"); },
  get unverified() { return connectorText("providers.github.unverified"); },
  get recorded() { return connectorText("providers.common.recorded"); },
};
const freshnessLabels: Record<RecordedCoverage["freshness"], string> = {
  get unknown() { return connectorText("providers.github.unknown"); },
  get unscheduled() { return connectorText("providers.github.unscheduled"); },
  get current() { return connectorText("providers.github.current"); },
  get stale() { return connectorText("providers.github.stale"); },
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
  const { t } = useTranslation("evidence-connectors");
  const { cadence, coverage, lastVerifiedAt, freshness, repository, scopeStatus } = result;
  return (
    <Facts>
      <MetadataListItem label={t("providers.github.connectionScope")}>
        <TightStack>
          <Text>{scopeLabels[scopeStatus]}</Text>
          {scopeStatus !== "not_configured" && (
            <Text type="supporting" color="secondary">
              {lastVerifiedAt ? (
                <>
                  {t("providers.common.verified")} <CheckTimestamp value={lastVerifiedAt} />
                </>
              ) : (
                t("providers.github.noVerificationRecorded")
              )}
            </Text>
          )}
        </TightStack>
      </MetadataListItem>
      {repository && (
        <MetadataListItem label={t("providers.common.repository")}>
          <MachineText>{repository}</MachineText>
        </MetadataListItem>
      )}
      {coverage && (
        <>
          <MetadataListItem label={t("providers.github.coverageFreshness")}>{freshnessLabels[freshness]}</MetadataListItem>
          <MetadataListItem label={t("providers.github.collectionCadence")}>
            {cadence
              ? t("providers.github.everyHour", { count: cadence.intervalHours, amount: connectorCount(cadence.intervalHours) })
              : t("providers.github.noEnabledScheduleForThisScope")}
          </MetadataListItem>
          {cadence && (
            <MetadataListItem label={t("providers.github.nextScheduledDelivery")}>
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
  const { t } = useTranslation("evidence-connectors");
  const last = coverage.lastWindow;
  return (
    <Region level={3} title={t("providers.github.latestCollectionWindow")} headingId={WINDOW_HEADING_ID}>
      <Facts>
        <MetadataListItem label={t("providers.github.windowStatus")}>
          {last ? (
            <TightStack>
              <Text>{last.complete ? t("providers.github.complete") : t("providers.github.incomplete2")}</Text>
              <Text type="supporting" color="secondary">
                {last.captured !== null
                  ? t("providers.github.capturedPulls", { count: last.captured, amount: connectorCount(last.captured) })
                  : collectionFailureMessage(last.reason)}
              </Text>
            </TightStack>
          ) : (
            t("providers.github.noCollectionWindowRecorded")
          )}
        </MetadataListItem>
        {last && (
          <MetadataListItem label={t("providers.github.windowRange")}>
            {t("providers.github.from")} <CheckTimestamp value={last.from} /> {t("providers.github.untilTime")} <CheckTimestamp value={last.until} /> {t("providers.github.exclusive")}
          </MetadataListItem>
        )}
        {last && (
          <MetadataListItem label={t("providers.common.recorded")}>
            <CheckTimestamp value={last.recordedAt} />
          </MetadataListItem>
        )}
        <MetadataListItem label={t("providers.github.lastCompleteHorizon")}>
          {coverage.checkpoint ? (
            <>
              <CheckTimestamp value={coverage.checkpoint} /> {t("providers.github.exclusive")}
            </>
          ) : (
            t("providers.github.noCompleteHorizonRecorded")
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
  const { t } = useTranslation("evidence-connectors");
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
        <TextLink href={workspaceHref("github")}>
          {t("providers.github.githubConnection")}
        </TextLink>
      )}
      {placement === "home" ? (
        <TextLink href="#github-schedule-heading">
          {t("providers.github.githubSchedule")}
        </TextLink>
      ) : (
        <TextLink href="#github-runs-heading">
          {t("providers.github.runHistory")}
        </TextLink>
      )}
    </>
  );
  const refreshAction = (
    <Button
      label={t("providers.github.refreshRecordedCoverage")}
      variant="secondary"
      isLoading={state.kind === "loading" && Boolean(coverage)}
      isDisabled={state.kind === "loading"}
      onClick={() => load(true)}
    />
  );

  return (
    <Region
      title={t("providers.github.recordedGitHubCoverage")}
      mark={placement === "home" ? { kind: "connector", id: "github" } : undefined}
      headingId="recorded-github-coverage-heading"
      isFocusTarget
      meta={coverage && metaLine([
        <>{t("providers.github.asOf")} <CheckTimestamp value={coverage.asOf} /></>,
        placement === "home" && failedRead && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<>{links}{refreshAction}</>}
    >
      {state.kind === "loading" && !coverage && (
        <PendingBox label={t("providers.github.loadingRecordedGitHubCoverage")}>
          <ConnectionSkeletonBody />
        </PendingBox>
      )}
      {state.kind === "unavailable" && (
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={3}>{t("providers.github.recordedGitHubCoverageUnavailable")}</Heading>}
        />
      )}
      {failedRead && !coverage && (
        placement === "connector"
          ? <PageFailure kind="load" title={t("providers.github.couldNotLoadTheRecordedGitHubCoverage")} onRetry={retryRead} />
          : <Text color="secondary">{t("providers.common.notAvailable")}</Text>
      )}
      {failedRead && coverage && placement === "connector" && (
        <PageFailure
          kind="refresh"
          title={t("providers.github.couldNotRefreshTheRecordedGitHubCoverage")}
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
