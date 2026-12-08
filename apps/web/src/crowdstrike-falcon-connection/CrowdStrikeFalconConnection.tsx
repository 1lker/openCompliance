import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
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
  PageHeaderMenu,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import CrowdStrikeFalconAccessRegion, { falconCloudLabel } from "./CrowdStrikeFalconAccessRegion";
import CrowdStrikeFalconComputersRegion from "./CrowdStrikeFalconComputersRegion";
import CrowdStrikeFalconNotice, {
  hasCompleteCollection,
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

const CROWDSTRIKE_FALCON_MARK = { kind: "connector", id: "crowdstrike_falcon" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "ready";

const SHIPPED_TESTS = [
  {
    ruleId: SENSOR_COVERAGE_RULE_ID,
    title: "CrowdStrike Falcon sensor coverage of managed computers",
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

function resolveRunUnsetSettings(
  coverageReasons: readonly CoverageReason[],
  scope: TestScopeState | undefined,
  scopeMatchesRun: boolean,
  missingParameters: readonly string[],
): readonly string[] | undefined {
  if (!coverageReasons.includes("setting_not_set")) return undefined;
  if (scopeMatchesRun && scope?.unsetSettings && scope.unsetSettings.length > 0) {
    return scope.unsetSettings;
  }
  if (missingParameters.length > 0) {
    return missingParameters.map((name) => PARAMETER_LABELS[name] ?? name);
  }
  return undefined;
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
      ? `${run.assessment.covered} of ${run.assessment.inScope} covered`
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
  const resultCell = (row: FalconTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">Not available</Text>;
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

  const checkedTime = (row: FalconTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: FalconTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">Not available</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };

  const narrowColumns: TableColumn<FalconTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<FalconTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="CrowdStrike Falcon tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ControlApiError) {
    if (error.code === "connector_disconnected") return "CrowdStrike Falcon is disconnected.";
    if (error.code === "invalid_schedule_interval") return "Enter a whole number from 1 to 168 hours.";
    if (error.status === 404 || error.code === "not_found") {
      return "CrowdStrike Falcon is not configured for this workspace.";
    }
  }
  return enabled ? "The schedule could not be saved. Try again." : "The schedule could not be turned off. Try again.";
}

/** The CrowdStrike Falcon tenant this workspace reads: its test, device roster coverage and read-only scope. */
export default function CrowdStrikeFalconConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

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

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runCrowdStrikeFalconCheck(access),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      scheduleCrowdStrikeFalconCheck(access, intervalHours, enabled),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "crowdstrike_falcon", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done("CrowdStrike Falcon check started"),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.status === 409) {
          const message = error.code === "crowdstrike_falcon_run_in_progress"
            ? "A CrowdStrike Falcon run is already in progress."
            : error.code === "connector_disconnected"
              ? "CrowdStrike Falcon is disconnected."
              : error.code === "collection_paused"
                ? "Collection is paused until an administrator confirms this restored installation."
                : "The CrowdStrike Falcon check could not start right now.";
          toast.failed(message);
          refresh();
        } else if (error instanceof ControlApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed("CrowdStrike Falcon is not configured for this workspace.");
          refresh();
        } else {
          toast.failed("The CrowdStrike Falcon check could not run.", { retry: runNow });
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
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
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
        toast.done("CrowdStrike Falcon is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError("CrowdStrike Falcon could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("CrowdStrike Falcon is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed("CrowdStrike Falcon could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="crowdstrike-falcon" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={CROWDSTRIKE_FALCON_MARK} actions={null}>
        <Banner
          status="warning"
          title="The CrowdStrike Falcon connection is not available"
          description="Only an operator of this workspace can see the CrowdStrike Falcon connection."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={CROWDSTRIKE_FALCON_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the CrowdStrike Falcon connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => void query.refetch()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={CROWDSTRIKE_FALCON_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="CrowdStrike Falcon"
          labelledBy={headingId}
          access={access}
          consequence="Endpoint sensor coverage checks cannot run until the server administrator connects a CrowdStrike Falcon tenant with an operator-managed client secret file."
        />
        <CrowdStrikeFalconAccessRegion
          scopes={connection.scopes}
          configured={false}
          description="The read-only API client uses an operator-managed client secret file on the server against one of CrowdStrike's official Falcon clouds (api.crowdstrike.com, api.us-2.crowdstrike.com, api.eu-1.crowdstrike.com, or api.laggar.gcw.crowdstrike.com). No credential is entered or stored in Open Compliance."
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = connection.latestRun ? "Run again" : "Run now";

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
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
        label="CrowdStrike Falcon connection actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule",
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: "Disconnect",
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
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Falcon cloud">
          <BreakAtSeparators value={falconCloudLabel(connection.baseUrl)} />
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun
              ? <DateText value={connection.latestRun.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? "Stopped" : "Not scheduled"}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read CrowdStrike Falcon at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect CrowdStrike Falcon?"
          description="No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      )}
    </>
  );

  return (
    <Page
      type="connection"
      mark={CROWDSTRIKE_FALCON_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<CrowdStrikeFalconNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="The CrowdStrike Falcon check that runs on this tenant. Open the test to inspect its history and configure its settings."
      >
        <FalconTestsTable rows={testRows} running={running} />
      </Region>

      <CrowdStrikeFalconComputersRegion connection={connection} />

      <CrowdStrikeFalconAccessRegion
        scopes={connection.scopes}
        configured
        description="The read-only API scope required on the Falcon API client. Each run reads the operator-managed client secret file fresh on the server and exchanges it for a short-lived token in memory."
      />
    </Page>
  );
}
