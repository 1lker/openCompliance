import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useScheduledActions } from "../connector-screen/useScheduledActions";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { intervalText } from "../connectors/ScheduleDialog";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Region } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import KnowBe4AccessRegion from "./KnowBe4AccessRegion";
import {
  buildKnowBe4TestRows,
  knowBe4RegionLabel,
  rosterFactText,
  type CatalogLoadState,
  type DataFailure,
} from "./knowbe4Meta";
import KnowBe4Notice from "./KnowBe4Notice";
import KnowBe4PeopleRegion from "./KnowBe4PeopleRegion";
import KnowBe4TestsTable from "./KnowBe4TestsTable";
import { knowBe4ConnectionKeys, knowBe4ConnectionQuery, knowBe4TestsQuery } from "./queries";
import { runKnowBe4Check, scheduleKnowBe4Check, type Knowbe4Connection as Connection } from "./transport";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.knowbe4.knowbe4IsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.knowbe4.knowbe4IsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The KnowBe4 account this workspace reads: its training check, HR roster matching, and read-only Reporting API access. */
export default function KnowBe4Connection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");

  const queryClient = useQueryClient();
  const query = useQuery(knowBe4ConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 401
        ? { kind: "loading" }
        : query.error instanceof ApiError && query.error.status === 403
          ? { kind: "unavailable" }
          : { kind: "error" }
      : { kind: "loading" };

  const configured = load.kind === "ready" && load.connection.configured;
  const testsQuery = useQuery(knowBe4TestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: knowBe4ConnectionKeys.tests(access), exact: true });
    }
    wasRunning.current = isRunning;
  }, [access, isRunning, queryClient]);

  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  const writeConnection = useCallback((next: Connection) => {
    queryClient.setQueryData(knowBe4ConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: knowBe4ConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: knowBe4ConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { headerActions, overlays } = useScheduledActions({
    provider: "knowbe4",
    access,
    connection: query.data,
    run: runKnowBe4Check,
    schedule: scheduleKnowBe4Check,
    writeConnection,
    refresh,
    scheduleErrorMessage,
    text: {
      started: t("providers.knowbe4.knowbe4CheckStarted"),
      busy: t("providers.knowbe4.aKnowBe4RunIsAlreadyInProgress"),
      disconnected: t("providers.knowbe4.knowbe4IsDisconnected"),
      paused: t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
      conflict: t("providers.knowbe4.theKnowBe4CheckCouldNotStartRightNow"),
      missing: t("providers.knowbe4.knowbe4IsNotConfiguredForThisWorkspace"),
      failed: t("providers.knowbe4.theKnowBe4CheckCouldNotRun"),
      disconnectFailed: t("providers.knowbe4.knowbe4CouldNotBeDisconnectedTryAgain"),
      connected: t("providers.knowbe4.knowbe4IsConnectedAgain"),
      reconnectFailed: t("providers.knowbe4.knowbe4CouldNotBeReconnectedTryAgain"),
      menu: t("providers.knowbe4.knowbe4ConnectionActions"),
      subtitle: t("providers.knowbe4.scheduledRunsReadKnowBe4AtThisIntervalIn"),
      confirm: t("providers.knowbe4.disconnectKnowBe4"),
      hint: t("providers.common.noNewRunStartsIncludingScheduledRunsEvery"),
      runAgain: t("providers.common.runAgain2"),
    },
  });

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildKnowBe4TestRows(load.connection, testsQuery.data?.entries, catalogState)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="knowbe4" />;

  if (load.kind === "unavailable") {
    return (
      <ConnectorScreen provider="knowbe4" denied />
    );
  }

  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="knowbe4"
        failure={{
          title: t("providers.knowbe4.couldNotLoadTheKnowBe4Connection"),
          description: t("providers.common.theConnectionAndTheLatestResultsCouldNot"),
          onRetry: () => void query.refetch(),
        }}
      />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider="knowbe4"
        setup={{
          access,
          consequence: t("providers.knowbe4.securityAwarenessTrainingCompletionChecksCannotRunUntil"),
          permissions: (
            <KnowBe4AccessRegion
              scopes={connection.scopes}
              description={t("providers.knowbe4.readOnlyGETEndpointsCalledOnTheRegional")}
            />
          ),
        }}
      />
    );
  }

  const { running, disconnected, schedule } = connection;
  const runLabel = connection.latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");

  const connectionRefetchFailed = query.isRefetchError;
  const testsRefetchFailed = testsQuery.isRefetchError;
  const testsLoadFailed = catalogState === "error";
  const dataFailure: DataFailure | null = connectionRefetchFailed || testsRefetchFailed || testsLoadFailed
    ? {
      connectionRefetchFailed,
      connectionLoadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      testsLoadFailed,
      testsRefetchFailed,
      testsLoadedAt: testsQuery.dataUpdatedAt > 0 ? new Date(testsQuery.dataUpdatedAt).toISOString() : null,
      retry: retryFailed,
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.region")}>
          <BreakAtSeparators value={knowBe4RegionLabel(connection.baseUrl, connection.regionLabel)} />
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun
              ? <DateText value={connection.latestRun.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.knowbe4.hrRoster")}>
          {rosterFactText(connection.latestRun)}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  return (
    <ConnectorScreen
      provider="knowbe4"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<KnowBe4Notice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.knowbe4.theKnowBe4SecurityAwarenessTrainingCheckThatRuns")}
      >
        <KnowBe4TestsTable rows={testRows} running={running} />
      </Region>

      <KnowBe4PeopleRegion connection={connection} runLabel={runLabel} />

      <KnowBe4AccessRegion
        scopes={connection.scopes}
        description={t("providers.knowbe4.eachRunReadsTheServerManagedReportingAPI")}
      />
    </ConnectorScreen>
  );
}
