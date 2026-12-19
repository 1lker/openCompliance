import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useScheduledActions } from "../connector-screen/useScheduledActions";
import { connectorText } from "../connectors/connectorText";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { hasCompleteCollection, resolveRunUnsetSettings } from "../connectors/runCoverage";
import { intervalText } from "../connectors/ScheduleDialog";
import { ApiError } from "../shared/apiError";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Region } from "../ui/layout";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import CrowdStrikeFalconAccessRegion, { falconCloudLabel } from "./CrowdStrikeFalconAccessRegion";
import CrowdStrikeFalconComputersRegion from "./CrowdStrikeFalconComputersRegion";
import CrowdStrikeFalconNotice, {
  PARAMETER_LABELS,
  type DataFailure,
} from "./CrowdStrikeFalconNotice";
import {
  crowdStrikeFalconConnectionKeys,
  crowdStrikeFalconConnectionQuery,
  crowdStrikeFalconTestsQuery,
} from "./queries";
import {
  runCrowdStrikeFalconCheck,
  scheduleCrowdStrikeFalconCheck,
  SENSOR_COVERAGE_RULE_ID,
  type CrowdstrikeFalconConnection as Connection,
  type CrowdstrikeFalconRun,
} from "./transport";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type CatalogLoadState = "loading" | "error" | "ready";

const SHIPPED_TESTS = [
  {
    ruleId: SENSOR_COVERAGE_RULE_ID,
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconSensorCoverageOfManagedComputers"); },
  },
  {
    ruleId: "crowdstrike-falcon-alerts-triaged",
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconAlertsAreTriagedWithinTheOperator"); },
  },
  {
    ruleId: "crowdstrike-falcon-discover-asset-discovery",
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconDiscoverAndNetworkScanPerformAutomated"); },
  },
  {
    ruleId: "crowdstrike-falcon-edr-telemetry-coverage",
    get title() { return connectorText("providers.crowdstrikeFalcon.managedWorkstationsAndServersStreamHealthyEDRTelemetry"); },
  },
  {
    ruleId: "crowdstrike-falcon-sensor-uninstall-protection",
    get title() { return connectorText("providers.crowdstrikeFalcon.everyFalconHostHasSensorUninstallAndMaintenance"); },
  },
  {
    ruleId: "crowdstrike-falcon-spotlight-scanner-active",
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconSpotlightActivelyEvaluatesHostVulnerabilitiesAgainst"); },
  },
] as const;

type FalconTestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<CrowdstrikeFalconRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, baseUrl: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = baseUrl
    ? entry.scopes.filter((scope) => scope.targetId === baseUrl)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): FalconTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: FalconTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): FalconTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.baseUrl);
    const run = connection.latestRun;
    const isSensorCoverage = ruleId === SENSOR_COVERAGE_RULE_ID;
    const summary = isSensorCoverage
      && run
      && run.failure === null
      && hasCompleteCollection(run.assessment)
      && run.assessment.inScope > 0
      ? connectorText("providers.crowdstrikeFalcon.ofCovered", { v0: run.assessment.covered, v1: run.assessment.inScope })
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (isSensorCoverage && run && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((run.checkId !== "" && scope.checkId === run.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary,
        status: "ready",
        result: run.assessment.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          run.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          run.assessment.missingParameters,
          (name) => PARAMETER_LABELS[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: run.checkId || null,
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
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

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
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
      summary: null,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of SHIPPED_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "crowdstrike_falcon" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function FalconTestsTable({ rows, running }: { rows: readonly FalconTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  return <ConnectorTestsTable label={t("providers.crowdstrikeFalcon.crowdstrikeFalconTests")} rows={rows} running={running} />;
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To168");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The CrowdStrike Falcon tenant this workspace reads: its tests, device roster coverage and read-only scopes. */
export default function CrowdStrikeFalconConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");

  const queryClient = useQueryClient();
  const query = useQuery(crowdStrikeFalconConnectionQuery(access));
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
  const testsQuery = useQuery(crowdStrikeFalconTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: crowdStrikeFalconConnectionKeys.tests(access), exact: true });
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
    queryClient.setQueryData(crowdStrikeFalconConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: crowdStrikeFalconConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: crowdStrikeFalconConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { headerActions, overlays } = useScheduledActions({
    provider: "crowdstrike_falcon",
    access,
    connection: query.data,
    run: runCrowdStrikeFalconCheck,
    schedule: scheduleCrowdStrikeFalconCheck,
    writeConnection,
    refresh,
    scheduleErrorMessage,
    text: {
      started: t("providers.crowdstrikeFalcon.crowdstrikeFalconRunStarted"),
      busy: t("providers.crowdstrikeFalcon.aCrowdStrikeFalconRunIsAlreadyInProgress"),
      disconnected: t("providers.crowdstrikeFalcon.crowdstrikeFalconIsDisconnected"),
      paused: t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2"),
      conflict: t("providers.crowdstrikeFalcon.theCrowdStrikeFalconRunCouldNotStartRight"),
      missing: t("providers.crowdstrikeFalcon.crowdstrikeFalconIsNotConfiguredForThisWorkspace"),
      failed: t("providers.crowdstrikeFalcon.theCrowdStrikeFalconRunCouldNotStart"),
      disconnectFailed: t("providers.crowdstrikeFalcon.crowdstrikeFalconCouldNotBeDisconnectedTryAgain"),
      connected: t("providers.crowdstrikeFalcon.crowdstrikeFalconIsConnectedAgain"),
      reconnectFailed: t("providers.crowdstrikeFalcon.crowdstrikeFalconCouldNotBeReconnectedTryAgain"),
      menu: t("providers.crowdstrikeFalcon.crowdstrikeFalconConnectionActions"),
      subtitle: t("providers.crowdstrikeFalcon.scheduledRunsReadCrowdStrikeFalconAtThisInterval"),
      confirm: t("providers.crowdstrikeFalcon.disconnectCrowdStrikeFalcon"),
      hint: t("providers.common.noNewRunStartsIncludingScheduledRunsEvery2"),
      runAgain: t("providers.common.runAgain"),
    },
  });

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="crowdstrike-falcon" />;

  if (load.kind === "unavailable") {
    return (
      <ConnectorScreen provider="crowdstrike_falcon" denied />
    );
  }

  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="crowdstrike_falcon"
        failure={{
          title: t("providers.crowdstrikeFalcon.couldNotLoadTheCrowdStrikeFalconConnection"),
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
        provider="crowdstrike_falcon"
        setup={{
          access,
          consequence: t("providers.crowdstrikeFalcon.crowdstrikeFalconChecksCannotRunUntilAnAdministrator"),
          permissions: (
            <CrowdStrikeFalconAccessRegion
              scopes={connection.scopes}
              configured={false}
              description={t("providers.crowdstrikeFalcon.readOnlyScopesForTheFalconAPIClient")}
            />
          ),
        }}
      />
    );
  }

  const { running, disconnected, schedule } = connection;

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
        <MetadataListItem label={t("providers.crowdstrikeFalcon.falconCloud")}>
          <BreakAtSeparators value={falconCloudLabel(connection.baseUrl)} />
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
      </Facts>
    </ContentStack>
  );

  return (
    <ConnectorScreen
      provider="crowdstrike_falcon"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<CrowdStrikeFalconNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
      >
        <FalconTestsTable rows={testRows} running={running} />
      </Region>

      <CrowdStrikeFalconComputersRegion connection={connection} />

      <CrowdStrikeFalconAccessRegion
        scopes={connection.scopes}
        configured
        description={t("providers.crowdstrikeFalcon.readOnlyScopesGrantedToTheFalconAPI")}
      />
    </ConnectorScreen>
  );
}
