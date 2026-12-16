import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { hasCompleteCollection, resolveRunUnsetSettings } from "../connectors/runCoverage";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineFacts,
  InlineRow,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import DatadogAccessRegion, { datadogSiteLabel } from "./DatadogAccessRegion";
import DatadogNotice, {
  PARAMETER_LABELS,
  type DataFailure,
} from "./DatadogNotice";
import DatadogPostureRegion, { retentionDaysText } from "./DatadogPostureRegion";
import {
  datadogConnectionKeys,
  datadogConnectionQuery,
  datadogTestsQuery,
} from "./queries";
import {
  configureDatadogSchedule,
  DATADOG_RULE_ID,
  runDatadogNow,
  type DatadogConnection as Connection,
  type DatadogRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const DATADOG_MARK = { kind: "connector", id: "datadog" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "ready";

const SHIPPED_TESTS = [
  {
    ruleId: DATADOG_RULE_ID,
    get title() { return connectorText("providers.datadog.datadogLogRetentionArchivesAndDetectionRules"); },
  },
] as const;

type DatadogTestRow = {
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

const COVERAGE_KINDS: Record<DatadogRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, site: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = site
    ? entry.scopes.filter((scope) => scope.targetId === site)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function runPostureSummary(run: DatadogRun): string {
  const { assessment } = run;
  const indexPart = assessment.requiredRetentionDays !== null
    ? connectorText("providers.datadog.ofIndexes", { v0: assessment.indexesMeetingRetention, v1: assessment.indexesTotal })
    : connectorText("providers.datadog.indexesTotal", { count: assessment.indexesTotal, amount: formatCount(assessment.indexesTotal) });
  const archivePart = connectorText("providers.datadog.workingArchivesCount", { count: assessment.workingArchives, amount: formatCount(assessment.workingArchives) });
  const rulePart = connectorText("providers.datadog.enabledRules", { count: assessment.enabledDetectionRulesTotal, amount: formatCount(assessment.enabledDetectionRulesTotal) });
  return `${indexPart} · ${archivePart} · ${rulePart}`;
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): DatadogTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: DatadogTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): DatadogTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.site);
    const run = connection.latestRun;
    const isLogRule = ruleId === DATADOG_RULE_ID;
    const summary = isLogRule
      && run
      && run.failure === null
      && hasCompleteCollection(run.assessment)
      ? runPostureSummary(run)
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (isLogRule && run && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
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
    if (entry.provider === "datadog" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function DatadogTestsTable({ rows, running }: { rows: readonly DatadogTestRow[]; running: boolean }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const resultCell = (row: DatadogTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">{tProvider("providers.common.notAvailable")}</Text>;
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined}
          />
        )}
      </TightStack>
    );
  };

  const checkedTime = (row: DatadogTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: DatadogTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">{tProvider("providers.common.notAvailable")}</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>;
  };

  const narrowColumns: TableColumn<DatadogTestRow>[] = [{
    key: "test",
    header: tProvider("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<DatadogTestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: tProvider("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: tProvider("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.datadog.datadogTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.datadog.datadogIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To168");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.datadog.datadogIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The Datadog site this workspace reads: its test, observed log posture, and read-only permissions. */
export default function DatadogConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(datadogConnectionQuery(access));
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
  const testsQuery = useQuery(datadogTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: datadogConnectionKeys.tests(access), exact: true });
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
    queryClient.setQueryData(datadogConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: datadogConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: datadogConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runDatadogNow(access),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      configureDatadogSchedule(access, intervalHours, enabled),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "datadog", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done(tProvider("providers.datadog.datadogCheckStarted")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "datadog_run_in_progress"
            ? tProvider("providers.datadog.aDatadogRunIsAlreadyInProgress")
            : error.code === "connector_disconnected"
              ? tProvider("providers.datadog.datadogIsDisconnected")
              : error.code === "collection_paused"
                ? tProvider("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2")
                : tProvider("providers.datadog.theDatadogCheckCouldNotStartRightNow");
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(tProvider("providers.datadog.datadogIsNotConfiguredForThisWorkspace"));
          refresh();
        } else {
          toast.failed(tProvider("providers.datadog.theDatadogCheckCouldNotRun"), { retry: runNow });
        }
      },
    });
  }, [startRun, refresh, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? tProvider("providers.common.scheduleSaved") : tProvider("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = scheduleErrorMessage(error, change.enabled);
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(tProvider("providers.datadog.datadogIsDisconnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(tProvider("providers.datadog.datadogCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(tProvider("providers.datadog.datadogIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(tProvider("providers.datadog.datadogCouldNotBeReconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="datadog" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={DATADOG_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={DATADOG_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={tProvider("providers.datadog.couldNotLoadTheDatadogConnection")}
          description={tProvider("providers.common.theConnectionAndTheLatestResultsCouldNot2")}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={DATADOG_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="datadog"
          labelledBy={headingId}
          access={access}
          consequence={tProvider("providers.datadog.logRetentionArchiveAndDetectionRuleChecksCannot")}
          permissions={(
            <DatadogAccessRegion
              permissions={connection.permissions}
              configured={false}
              description={tProvider("providers.datadog.useACustomRoleWithOnlyTheFour")}
            />
          )}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = connection.latestRun ? tProvider("providers.common.runAgain") : tProvider("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label={tProvider("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={savingSchedule || disconnected}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label={tProvider("providers.datadog.datadogConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: tProvider("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: tProvider("providers.common.disableSchedule"),
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...connectionHeaderLinks,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: tProvider("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: tProvider("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
        ]}
      />
    </>
  );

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
    <ContentStack as="section" aria-label={tProvider("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={tProvider("providers.datadog.datadogSite")}>
          <BreakAtSeparators value={datadogSiteLabel(connection.site)} />
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : tProvider("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun
              ? <DateText value={connection.latestRun.finishedAt} withTime />
              : tProvider("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.nextRun")}>
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? tProvider("providers.common.stopped") : tProvider("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.datadog.requiredRetention")}>
          {connection.parameters.minLogRetentionDays !== null
            ? retentionDaysText(connection.parameters.minLogRetentionDays)
            : <TextLink href={testHref(DATADOG_RULE_ID)}>{tProvider("providers.common.notSet")}</TextLink>}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={tProvider("providers.datadog.scheduledRunsReadDatadogAtThisIntervalIn")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={tProvider("providers.datadog.disconnectDatadog")}
          description={tProvider("providers.common.noNewRunStartsIncludingScheduledRunsEvery2")}
          actionLabel={tProvider("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={DATADOG_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<DatadogNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={tProvider("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={tProvider("providers.datadog.theDatadogCheckThatRunsOnThisSite")}
      >
        <DatadogTestsTable rows={testRows} running={running} />
      </Region>

      <DatadogPostureRegion connection={connection} />

      <DatadogAccessRegion
        permissions={connection.permissions}
        configured
        description={tProvider("providers.datadog.useACustomRoleWithOnlyTheFour2")}
      />
    </Page>
  );
}
