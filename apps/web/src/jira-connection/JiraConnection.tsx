import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import {
  hasCompleteCollection,
  resolveRunOverlappingSettings,
  resolveRunUnsetSettings,
} from "../connectors/runCoverage";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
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
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  Facts,
  InlineFacts,
  InlineRow,
  MachineText,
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
import JiraAccessRegion, { jiraSiteHost } from "./JiraAccessRegion";
import JiraNotice, { ACCESS_PARAMETER_LABELS, PARAMETER_LABELS, type DataFailure } from "./JiraNotice";
import JiraTicketsRegion, { approvalSummary, JiraAccessRequestsRegion } from "./JiraTicketsRegion";
import { jiraConnectionKeys, jiraConnectionQuery, jiraTestsQuery } from "./queries";
import {
  JIRA_ACCESS_RULE_ID,
  JIRA_RULE_ID,
  runJiraCheck,
  scheduleJiraCheck,
  type JiraConnection as Connection,
  type JiraRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const JIRA_MARK = { kind: "connector", id: "jira" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "ready";

const SHIPPED_TESTS = [
  {
    ruleId: JIRA_RULE_ID,
    get title() { return connectorText("providers.jira.jiraCloudChangeApprovals"); },
  },
  {
    ruleId: JIRA_ACCESS_RULE_ID,
    get title() { return connectorText("providers.jira.jiraCloudAccessRequestApprovals"); },
  },
] as const;

type JiraTestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  overlappingSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<JiraRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, cloudId: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = cloudId
    ? entry.scopes.filter((scope) => scope.targetId === cloudId)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): JiraTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: JiraTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): JiraTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.cloudId);
    const run = connection.latestRun;
    const runCheck = !run
      ? null
      : ruleId === JIRA_RULE_ID
        ? {
          assessment: run.assessment,
          checkId: run.checkId || null,
          overlappingKeys: ["approved_statuses", "implemented_statuses"] as const,
          parameterLabels: PARAMETER_LABELS,
        }
        : ruleId === JIRA_ACCESS_RULE_ID && run.accessRequests
          ? {
            assessment: run.accessRequests.assessment,
            checkId: run.accessRequests.checkId || null,
            overlappingKeys: ["approved_statuses", "granted_statuses"] as const,
            parameterLabels: ACCESS_PARAMETER_LABELS,
          }
          : null;
    const summary = runCheck
      && run
      && run.failure === null
      && hasCompleteCollection(runCheck.assessment)
      && runCheck.assessment.sampledTickets > 0
      ? approvalSummary(runCheck.assessment)
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (run && runCheck && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((runCheck.checkId !== null && scope.checkId === runCheck.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary,
        status: "ready",
        result: runCheck.assessment.outcome,
        coverage: COVERAGE_KINDS[runCheck.assessment.coverage],
        coverageReasons: runCheck.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          runCheck.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          runCheck.assessment.missingParameters,
          (name) => runCheck.parameterLabels[name] ?? name,
        ),
        overlappingSettings: resolveRunOverlappingSettings(
          runCheck.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          runCheck.overlappingKeys,
          (name) => runCheck.parameterLabels[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: runCheck.checkId ?? (scopeMatchesRun ? (scope?.checkId ?? null) : null),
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
        overlappingSettings: scope.overlappingSettings,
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
    if (entry.provider === "jira" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function JiraTestsTable({ rows, running }: { rows: readonly JiraTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: JiraTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0
              ? reasonText(row.coverageReasons, row.unsetSettings, row.overlappingSettings)
              : undefined}
          />
        )}
      </TightStack>
    );
  };

  const checkedTime = (row: JiraTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: JiraTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">{t("providers.common.notAvailable")}</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>;
  };

  const narrowColumns: TableColumn<JiraTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<JiraTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.jira.jiraCloudTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.jira.jiraCloudIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.jira.jiraCloudIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The Jira Cloud site this workspace reads: its approval tests, sampled tickets, and read-only scopes. */
export default function JiraConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "jira");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(jiraConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 401
        ? { kind: "loading" }
        : query.error instanceof ApiError && query.error.status === 403
          ? { kind: "unavailable" }
          : { kind: "error" }
      : { kind: "loading" };

  const credentials = useCredentialChange(access, "jira", Boolean(query.data?.configured && !query.data.disconnected));
  const configured = load.kind === "ready" && load.connection.configured;
  const testsQuery = useQuery(jiraTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: jiraConnectionKeys.tests(access), exact: true });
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
    queryClient.setQueryData(jiraConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: jiraConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: jiraConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runJiraCheck(access),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      scheduleJiraCheck(access, intervalHours, enabled),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "jira", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.jira.jiraCloudCheckStarted")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "jira_run_in_progress"
            ? t("providers.jira.aJiraCloudRunIsAlreadyInProgress")
            : error.code === "connector_disconnected"
              ? t("providers.jira.jiraCloudIsDisconnected")
              : error.code === "collection_paused"
                ? t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis")
                : t("providers.jira.theJiraCloudCheckCouldNotStartRight");
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(t("providers.jira.jiraCloudIsNotConfiguredForThisWorkspace"));
          refresh();
        } else {
          toast.failed(t("providers.jira.theJiraCloudCheckCouldNotRun"), { retry: runNow });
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
        toast.done(t("providers.jira.jiraCloudIsDisconnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.jira.jiraCloudCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.jira.jiraCloudIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.jira.jiraCloudCouldNotBeReconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="jira" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={JIRA_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={JIRA_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.jira.couldNotLoadTheJiraCloudConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={JIRA_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="jira"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.jira.changeAndAccessApprovalChecksCannotRunUntil")}
          permissions={(
            <JiraAccessRegion
              scopes={connection.scopes}
              authMode={connection.authMode}
              cloudId={connection.cloudId}
              siteUrl={connection.siteUrl}
              configured={false}
              description={t("providers.jira.readOnlyAtlassianCloudAPIScopesRequiredTo")}
            />
          )}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = connection.latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");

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
        label={t("providers.jira.jiraCloudConnectionActions")}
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

  const siteHost = jiraSiteHost(connection.siteUrl);
  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.jira.site")}>
          {siteHost ? (
            <MachineText><BreakAtSeparators value={siteHost} /></MachineText>
          ) : connection.cloudId ? (
            <Identifier value={connection.cloudId} label={t("providers.jira.cloudID2")} />
          ) : (
            t("providers.common.notAvailable")
          )}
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

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="jira" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.jira.scheduledRunsReadJiraCloudAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.jira.disconnectJiraCloud")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery")}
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
      mark={JIRA_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<JiraNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.jira.theJiraCloudChecksThatRunOnThis")}
      >
        <JiraTestsTable rows={testRows} running={running} />
      </Region>

      <JiraTicketsRegion connection={connection} />

      <JiraAccessRequestsRegion connection={connection} />

      <JiraAccessRegion
        scopes={connection.scopes}
        authMode={connection.authMode}
        cloudId={connection.cloudId}
        siteUrl={connection.siteUrl}
        configured
        description={t("providers.jira.readOnlyAtlassianCloudAPIScopesUsedOn")}
      />
    </Page>
  );
}
