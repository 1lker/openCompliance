import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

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
    get title() { return connectorText("providers.bamboohr.bamboohrPeopleRosterIsCompleteAndCurrent"); },
    get relation() { return connectorText("providers.bamboohr.runsOnBambooHR"); },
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

  for (const known of BAMBOOHR_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title, known.relation));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "bamboohr" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title, connectorText("providers.bamboohr.runsOnBambooHR")));
    }
  }
  return rows;
}

function BambooHRTestsTable({ rows, running }: { rows: readonly BamboohrTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: BamboohrTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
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
    if (row.status === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck2")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>;
  };

  const narrowColumns: TableColumn<BamboohrTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          <InlineFacts items={[row.relation, row.summary, time]} />
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck2")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<BamboohrTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          <InlineFacts items={[row.relation, row.summary]} />
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.bamboohr.bamboohrTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.bamboohr.bamboohrIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To168");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.bamboohr.bamboohrIsNotConfiguredForThisWorkspace");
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

/** The BambooHR company this workspace reads: its roster check, people roster, joiners/leavers, and scopes. */
export default function BambooHRConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "bamboohr");
  const { t } = useTranslation("evidence-connectors");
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

  const credentials = useCredentialChange(access, "bamboohr", Boolean(query.data?.configured && !query.data.disconnected));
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
      onSuccess: () => toast.done(t("providers.bamboohr.bamboohrCheckStarted")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "bamboohr_run_in_progress"
            ? t("providers.bamboohr.aBambooHRRunIsAlreadyInProgress")
            : error.code === "connector_disconnected"
              ? t("providers.bamboohr.bamboohrIsDisconnected")
              : error.code === "collection_paused"
                ? t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2")
                : t("providers.bamboohr.theBambooHRCheckCouldNotStartRightNow");
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(t("providers.bamboohr.bamboohrIsNotConfiguredForThisWorkspace"));
          refresh();
        } else {
          toast.failed(t("providers.bamboohr.theBambooHRCheckCouldNotRun"), { retry: runNow });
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
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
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
        toast.done(t("providers.bamboohr.bamboohrIsDisconnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.bamboohr.bamboohrCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.bamboohr.bamboohrIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.bamboohr.bamboohrCouldNotBeReconnectedTryAgain"));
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
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={BAMBOOHR_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.bamboohr.couldNotLoadTheBambooHRConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot2")}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={BAMBOOHR_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="bamboohr"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.bamboohr.theBambooHRPeopleRosterCheckAndDownstreamOffboarding")}
          permissions={(
            <BambooHRAccessRegion
              scopes={connection.scopes}
              configured={false}
              subdomain={null}
              credentialSource={null}
            />
          )}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = connection.latestRun ? t("providers.common.runAgain") : t("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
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
        label={t("providers.bamboohr.bamboohrConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: t("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
          ...removal.items(disconnected),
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
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.bamboohr.companySubdomain")}>
          <BreakAtSeparators value={connection.subdomain ? `${connection.subdomain}.bamboohr.com` : t("providers.common.notAvailable")} />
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
        <MetadataListItem label={t("providers.common.people")}>
          {peopleFactValue(connection)}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="bamboohr" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.bamboohr.scheduledRunsReadBambooHRAtThisIntervalIn")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.bamboohr.disconnectBambooHR")}
          description={t("providers.bamboohr.noNewRunStartsIncludingScheduledRunsAnd")}
          actionLabel={t("providers.common.disconnect")}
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
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.bamboohr.theBambooHRRosterTestAndRelatedOffboardingTests")}
      >
        <BambooHRTestsTable rows={testRows} running={running} />
      </Region>

      <HrRosterRegion
        providerName="BambooHR"
        peopleNoun="employees"
        rosterDescription={t("providers.bamboohr.eachPersonSStatusHireAndTerminationDates")}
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
