import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useScheduledActions } from "../connector-screen/useScheduledActions";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { intervalText } from "../connectors/ScheduleDialog";
import { ApiError } from "../shared/apiError";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Region } from "../ui/layout";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { lacksViewCapability } from "../workspace-session/capabilities";
import HrRosterRegion, { type PeriodFailure } from "../hr-roster/HrRosterRegion";
import DeelAccessRegion from "./DeelAccessRegion";
import DeelNotice, { type DataFailure } from "./DeelNotice";
import { deelConnectionKeys, deelConnectionQuery, deelTestsQuery } from "./queries";
import {
  loadDeelJoinersAndLeavers,
  ROSTER_COMPLETE_RULE_ID,
  runDeelCheck,
  scheduleDeelCheck,
  type DeelConnection as Connection,
  type DeelRun,
} from "./transport";

const GOOGLE_LEAVERS_RULE_ID = "google-workspace.leavers-suspended";
const SLACK_LEAVERS_RULE_ID = "slack.leavers-deactivated";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type CatalogLoadState = "loading" | "error" | "forbidden" | "ready";

const DEEL_TESTS = [
  {
    ruleId: ROSTER_COMPLETE_RULE_ID,
    get title() { return connectorText("providers.deel.deelPeopleRosterIsCompleteAndCurrent"); },
    get relation() { return connectorText("providers.deel.runsOnDeel"); },
  },
  {
    ruleId: GOOGLE_LEAVERS_RULE_ID,
    get title() { return connectorText("providers.common.accountsOfPeopleWhoLeftAreSuspended"); },
    get relation() { return connectorText("providers.common.readsThePeopleRoster"); },
  },
  {
    ruleId: SLACK_LEAVERS_RULE_ID,
    get title() { return connectorText("providers.common.slackAccountsOfPeopleWhoLeftAreDeactivated"); },
    get relation() { return connectorText("providers.common.readsThePeopleRoster"); },
  },
] as const;

type DeelTestRow = {
  ruleId: string;
  title: string;
  relation: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<DeelRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  return [...entry.scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): DeelTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: DeelTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string, relation: string): DeelTestRow => {
    const entry = byId.get(ruleId);
    const isOwnRule = ruleId === ROSTER_COMPLETE_RULE_ID;
    const scope = latestScope(entry);
    const run = isOwnRule ? connection.latestRun : null;
    const summary = isOwnRule && run && run.failure === null && run.assessment.rosterComplete
      ? connectorText("providers.common.peopleMissing", { count: run.assessment.totalPeople, amount: connectorCount(run.assessment.totalPeople), missing: connectorCount(run.assessment.peopleWithMissingFields) })
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (run && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        summary,
        status: "ready",
        result: run.assessment.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        checkedAt: run.finishedAt,
        checkId: run.checkId || null,
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        summary: null,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        unsetSettings: scope.unsetSettings,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }

    if (isOwnRule && catalogState === "forbidden") {
      return {
        ruleId,
        title: fallbackTitle,
        relation,
        summary: null,
        status: "ready",
        result: "not_run",
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      };
    }

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        relation,
        summary: null,
        status: catalogState === "loading" ? "loading" : "unavailable",
        result: null,
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      };
    }

    return {
      ruleId,
      title: entry?.title ?? fallbackTitle,
      relation,
      summary: null,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of DEEL_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title, known.relation));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "deel" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title, connectorText("providers.deel.runsOnDeel")));
    }
  }
  return rows;
}

function DeelTestsTable({ rows, running }: { rows: readonly DeelTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ConnectorTestsTable
      label={t("providers.deel.deelTests")}
      rows={rows.map((row) => ({ ...row, facts: [row.relation] }))}
      running={running}
      runningFor={(ruleId) => ruleId === ROSTER_COMPLETE_RULE_ID}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.deel.deelIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To168");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.deel.deelIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

function peopleFactValue(connection: Connection): string {
  const run = connection.latestRun;
  if (!run) return connectorText("providers.common.noRosterYet");
  if (run.failure !== null || !run.assessment.rosterComplete) return connectorText("providers.common.rosterIncomplete");
  const { active, leavers } = run.assessment;
  return connectorText("providers.common.activeLeavers", { count: leavers, amount: connectorCount(leavers), active: connectorCount(active) });
}

/** The Deel organization this workspace reads: its roster check, people roster, joiners/leavers, and scopes. */
export default function DeelConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [periodFailure, setPeriodFailure] = useState<PeriodFailure | null>(null);

  const queryClient = useQueryClient();
  const query = useQuery(deelConnectionQuery(access));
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
  const canReadCatalog = !lacksViewCapability(access, "tests");
  const testsQuery = useQuery(deelTestsQuery(access, configured));
  const catalogState: CatalogLoadState = !canReadCatalog
    ? "forbidden"
    : testsQuery.data?.status === "forbidden"
      ? "forbidden"
      : testsQuery.data?.status === "ready"
        ? "ready"
        : testsQuery.isError && !testsQuery.isFetching
          ? "error"
          : "loading";
  const catalogEntries = testsQuery.data?.status === "ready" ? testsQuery.data.entries : undefined;

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: deelConnectionKeys.tests(access), exact: true });
    }
    wasRunning.current = isRunning;
  }, [access, isRunning, queryClient]);

  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
    if (periodFailure && periodFailure.kind !== "invalid_period") periodFailure.retry();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests, periodFailure]);

  const connectionQueryKey = useMemo(() => deelConnectionKeys.connection(access), [access]);
  const joinersAndLeaversQueryKey = useCallback(
    (asOf: string, from: string, to: string) => deelConnectionKeys.joinersAndLeavers(access, asOf, from, to),
    [access],
  );
  const loadPeriod = useCallback(
    (from: string, to: string, signal: AbortSignal) => loadDeelJoinersAndLeavers(access, from, to, signal),
    [access],
  );

  const writeConnection = useCallback((next: Connection) => {
    queryClient.setQueryData(deelConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: deelConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: deelConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { headerActions, overlays } = useScheduledActions({
    provider: "deel",
    access,
    connection: query.data,
    run: runDeelCheck,
    schedule: scheduleDeelCheck,
    writeConnection,
    refresh,
    scheduleErrorMessage,
    text: {
      started: t("providers.deel.deelCheckStarted"),
      busy: t("providers.deel.aDeelRunIsAlreadyInProgress"),
      disconnected: t("providers.deel.deelIsDisconnected"),
      paused: t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2"),
      conflict: t("providers.deel.theDeelCheckCouldNotStartRightNow"),
      missing: t("providers.deel.deelIsNotConfiguredForThisWorkspace"),
      failed: t("providers.deel.theDeelCheckCouldNotRun"),
      disconnectFailed: t("providers.deel.deelCouldNotBeDisconnectedTryAgain"),
      connected: t("providers.deel.deelIsConnectedAgain"),
      reconnectFailed: t("providers.deel.deelCouldNotBeReconnectedTryAgain"),
      menu: t("providers.deel.deelConnectionActions"),
      subtitle: t("providers.deel.scheduledRunsReadDeelAtThisIntervalIn"),
      confirm: t("providers.deel.disconnectDeel"),
      hint: t("providers.deel.noNewRunStartsIncludingScheduledRunsAnd2"),
      runAgain: t("providers.common.runAgain"),
    },
  });

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, catalogEntries, catalogState)
      : []),
    [load, catalogEntries, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="deel" />;

  if (load.kind === "unavailable") {
    return (
      <ConnectorScreen provider="deel" denied />
    );
  }

  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="deel"
        failure={{
          title: t("providers.deel.couldNotLoadTheDeelConnection"),
          description: t("providers.common.theConnectionAndTheLatestResultsCouldNot2"),
          onRetry: () => void query.refetch(),
        }}
      />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider="deel"
        setup={{
          access,
          consequence: t("providers.deel.theDeelPeopleRosterCheckAndDownstreamOffboarding"),
          permissions: (
            <DeelAccessRegion scopes={connection.scopes} configured={false} />
          ),
        }}
      />
    );
  }

  const { running, disconnected, schedule } = connection;
  const runLabel = connection.latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const connectionRefetchFailed = query.isRefetchError;
  const testsRefetchFailed = catalogState !== "forbidden" && testsQuery.isRefetchError;
  const testsLoadFailed = catalogState === "error";
  const dataFailure: DataFailure | null = connectionRefetchFailed || testsRefetchFailed || testsLoadFailed || periodFailure !== null
    ? {
      connectionRefetchFailed,
      connectionLoadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      testsLoadFailed,
      testsRefetchFailed,
      testsLoadedAt: testsQuery.dataUpdatedAt > 0 ? new Date(testsQuery.dataUpdatedAt).toISOString() : null,
      periodFailure,
      retry: retryFailed,
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.organization")}>{t("providers.deel.deelName")}</MetadataListItem>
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
        <MetadataListItem label={t("providers.common.people")}>
          {peopleFactValue(connection)}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  return (
    <ConnectorScreen
      provider="deel"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<DeelNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.deel.theDeelRosterTestAndRelatedOffboardingTests")}
      >
        <DeelTestsTable rows={testRows} running={running} />
      </Region>

      <HrRosterRegion
        providerName="Deel"
        peopleNoun="people"
        rosterDescription={t("providers.deel.eachPersonSStatusStartAndCompletionDates")}
        roster={connection.roster}
        latestRun={connection.latestRun}
        runLabel={runLabel}
        connectionQueryKey={connectionQueryKey}
        joinersAndLeaversQueryKey={joinersAndLeaversQueryKey}
        loadJoinersAndLeavers={loadPeriod}
        onPeriodFailureChange={setPeriodFailure}
      />

      <DeelAccessRegion scopes={connection.scopes} configured />
    </ConnectorScreen>
  );
}
