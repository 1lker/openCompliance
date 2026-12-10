import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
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
  PageHeaderMenu,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { lacksViewCapability } from "../workspace-session/capabilities";
import HrRosterRegion, { type PeriodFailure } from "../hr-roster/HrRosterRegion";
import BambooHRAccessRegion from "./BambooHRAccessRegion";
import BambooHRNotice, { type DataFailure } from "./BambooHRNotice";
import {
  bamboohrConnectionKeys,
  bamboohrConnectionQuery,
  bamboohrTestsQuery,
} from "./queries";
import {
  loadBamboohrJoinersAndLeavers,
  ROSTER_COMPLETE_RULE_ID,
  runBamboohrCheck,
  scheduleBamboohrCheck,
  type BamboohrConnection as Connection,
  type BamboohrRun,
} from "./transport";

const BAMBOOHR_MARK = { kind: "connector", id: "bamboohr" } as const;
const GOOGLE_LEAVERS_RULE_ID = "google-workspace.leavers-suspended";
const SLACK_LEAVERS_RULE_ID = "slack.leavers-deactivated";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "forbidden" | "ready";

const BAMBOOHR_TESTS = [
  {
    ruleId: ROSTER_COMPLETE_RULE_ID,
    title: "BambooHR people roster is complete and current",
    relation: "Runs on BambooHR",
  },
  {
    ruleId: GOOGLE_LEAVERS_RULE_ID,
    title: "Accounts of people who left are suspended",
    relation: "Reads the people roster",
  },
  {
    ruleId: SLACK_LEAVERS_RULE_ID,
    title: "Slack accounts of people who left are deactivated",
    relation: "Reads the people roster",
  },
] as const;

type BamboohrTestRow = {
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

const COVERAGE_KINDS: Record<BamboohrRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, subdomain: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = subdomain
    ? entry.scopes.filter((scope) => scope.targetId === subdomain)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): BamboohrTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: BamboohrTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string, relation: string): BamboohrTestRow => {
    const entry = byId.get(ruleId);
    const isOwnRule = ruleId === ROSTER_COMPLETE_RULE_ID;
    const scope = latestScope(entry, isOwnRule ? connection.subdomain : null);
    const run = isOwnRule ? connection.latestRun : null;
    const summary = isOwnRule && run && run.failure === null && run.assessment.rosterComplete
      ? `${run.assessment.totalPeople} ${run.assessment.totalPeople === 1 ? "person" : "people"} (${run.assessment.peopleWithMissingFields} with missing fields)`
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

  for (const known of BAMBOOHR_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title, known.relation));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "bamboohr" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title, "Runs on BambooHR"));
    }
  }
  return rows;
}

function BambooHRTestsTable({ rows, running }: { rows: readonly BamboohrTestRow[]; running: boolean }) {
  const resultCell = (row: BamboohrTestRow) => {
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

  const checkedTime = (row: BamboohrTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running && row.ruleId === ROSTER_COMPLETE_RULE_ID
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: BamboohrTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">Not available</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };

  const narrowColumns: TableColumn<BamboohrTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          <InlineFacts items={[row.relation, row.summary, time]} />
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<BamboohrTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          <InlineFacts items={[row.relation, row.summary]} />
        </TightStack>
      ),
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="BambooHR tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return "BambooHR is disconnected.";
    if (error.code === "invalid_schedule_interval") return "Enter a whole number from 1 to 168 hours.";
    if (error.status === 404 || error.code === "not_found") {
      return "BambooHR is not configured for this workspace.";
    }
  }
  return enabled ? "The schedule could not be saved. Try again." : "The schedule could not be turned off. Try again.";
}

function peopleFactValue(connection: Connection): string {
  const run = connection.latestRun;
  if (!run) return "No roster yet";
  if (run.failure !== null || !run.assessment.rosterComplete) return "Roster incomplete";
  const { active, leavers } = run.assessment;
  return `${active} active · ${leavers} ${leavers === 1 ? "leaver" : "leavers"}`;
}

/** The BambooHR company this workspace reads: its roster check, people roster, joiners/leavers, and scopes. */
export default function BambooHRConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const [periodFailure, setPeriodFailure] = useState<PeriodFailure | null>(null);

  const queryClient = useQueryClient();
  const query = useQuery(bamboohrConnectionQuery(access));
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
  const testsQuery = useQuery(bamboohrTestsQuery(access, configured));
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
      void queryClient.invalidateQueries({ queryKey: bamboohrConnectionKeys.tests(access), exact: true });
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

  const connectionQueryKey = useMemo(() => bamboohrConnectionKeys.connection(access), [access]);
  const joinersAndLeaversQueryKey = useCallback(
    (asOf: string, from: string, to: string) => bamboohrConnectionKeys.joinersAndLeavers(access, asOf, from, to),
    [access],
  );
  const loadPeriod = useCallback(
    (from: string, to: string, signal: AbortSignal) => loadBamboohrJoinersAndLeavers(access, from, to, signal),
    [access],
  );

  const writeConnection = useCallback((next: Connection) => {
    queryClient.setQueryData(bamboohrConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: bamboohrConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: bamboohrConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runBamboohrCheck(access),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      scheduleBamboohrCheck(access, intervalHours, enabled),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "bamboohr", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done("BambooHR check started"),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "bamboohr_run_in_progress"
            ? "A BambooHR run is already in progress."
            : error.code === "connector_disconnected"
              ? "BambooHR is disconnected."
              : error.code === "collection_paused"
                ? "Collection is paused until an administrator confirms this restored installation."
                : "The BambooHR check could not start right now.";
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed("BambooHR is not configured for this workspace.");
          refresh();
        } else {
          toast.failed("The BambooHR check could not run.", { retry: runNow });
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
        toast.done("BambooHR is disconnected.");
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError("BambooHR could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("BambooHR is connected again."),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed("BambooHR could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, catalogEntries, catalogState)
      : []),
    [load, catalogEntries, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="bamboohr" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={BAMBOOHR_MARK} actions={null}>
        <Banner
          status="warning"
          title="The BambooHR connection is not available"
          description="Only an operator of this workspace can see the BambooHR connection."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={BAMBOOHR_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the BambooHR connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => void query.refetch()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={BAMBOOHR_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="BambooHR"
          labelledBy={headingId}
          access={access}
          consequence="The BambooHR people roster check and downstream offboarding checks cannot read employees from BambooHR until the server administrator connects a BambooHR company with an API key or OAuth access token file."
        />
        <BambooHRAccessRegion
          scopes={connection.scopes}
          configured={false}
          subdomain={null}
          credentialSource={null}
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
        label="BambooHR connection actions"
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
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Company subdomain">
          <BreakAtSeparators value={connection.subdomain ? `${connection.subdomain}.bamboohr.com` : "Not available"} />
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
        <MetadataListItem label="People">
          {peopleFactValue(connection)}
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
          subtitle="Scheduled runs read BambooHR at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect BambooHR?"
          description="No new run starts, including scheduled runs, and BambooHR stops supplying the active people roster. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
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
      mark={BAMBOOHR_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<BambooHRNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="The BambooHR roster test and related offboarding tests that read the workspace's people roster. Open a test to inspect its history and details."
      >
        <BambooHRTestsTable rows={testRows} running={running} />
      </Region>

      <HrRosterRegion
        providerName="BambooHR"
        peopleNoun="employees"
        rosterDescription="Each person's status, hire and termination dates, work email, manager, department, and job title. No home email, birth date, address, SSN, or pay is read."
        roster={connection.roster}
        latestRun={connection.latestRun}
        runLabel={runLabel}
        connectionQueryKey={connectionQueryKey}
        joinersAndLeaversQueryKey={joinersAndLeaversQueryKey}
        loadJoinersAndLeavers={loadPeriod}
        onPeriodFailureChange={setPeriodFailure}
      />

      <BambooHRAccessRegion
        scopes={connection.scopes}
        configured
        subdomain={connection.subdomain}
        credentialSource={connection.credentialSource}
      />
    </Page>
  );
}
