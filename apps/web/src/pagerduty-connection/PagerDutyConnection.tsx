import { connectorText } from "../connectors/connectorText";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { TestResultCell } from "../ui/status/TestResultCell";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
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
import { CHECK_RESULT_COLUMN_WIDTH,  type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import PagerDutyAccessRegion from "./PagerDutyAccessRegion";
import PagerDutyAuditTrailRegion from "./PagerDutyAuditTrailRegion";
import PagerDutyIncidentsRegion from "./PagerDutyIncidentsRegion";
import PagerDutyNotice, { type RefreshFailure } from "./PagerDutyNotice";
import PagerDutyServicesRegion from "./PagerDutyServicesRegion";
import { pagerDutyConnectionKeys, pagerDutyConnectionQuery } from "./queries";
import {
  AUDIT_TRAIL_RULE_ID,
  INCIDENT_TIMINGS_RULE_ID,
  POST_INCIDENT_REVIEWS_RULE_ID,
  runPagerDutyCheck,
  schedulePagerDutyCheck,
  SERVICE_ONCALL_COVERAGE_RULE_ID,
  type PagerdutyConnection as Connection,
  type PagerdutyTestSummary,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const PAGERDUTY_MARK = { kind: "connector", id: "pagerduty" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };

const SHIPPED_TESTS = [
  {
    ruleId: SERVICE_ONCALL_COVERAGE_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyServicesHaveActiveOnCallSchedulesAnd"); },
  },
  {
    ruleId: INCIDENT_TIMINGS_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyIncidentsRecordAcknowledgementAndResolutionTimes"); },
  },
  {
    ruleId: POST_INCIDENT_REVIEWS_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyMajorIncidentsHaveCompletedPostIncidentReviews"); },
  },
  {
    ruleId: AUDIT_TRAIL_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyAccountAuditTrailIsEnabledAndReadable"); },
  },
] as const;

type PagerDutyTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<PagerdutyTestSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function pagerDutyReasonText(reasons: readonly CoverageReason[]): string | undefined {
  if (reasons.length === 0) return undefined;
  return reasons
    .map((reason) => (reason === "out_of_licence" ? connectorText("providers.pagerduty.notOnThisPlan") : reasonText([reason])))
    .join(", ");
}

function accountLabel(connection: Connection): string {
  const region = connection.region === "eu" ? connectorText("providers.common.eu") : connectorText("providers.common.us");
  if (connection.subdomain) {
    const host = connection.region === "eu"
      ? `${connection.subdomain}.eu.pagerduty.com`
      : `${connection.subdomain}.pagerduty.com`;
    return `${host} (${region})`;
  }
  if (connection.targetId) {
    return `${connection.targetId.replace(/^https?:\/\//, "")} (${region})`;
  }
  return connectorText("providers.pagerduty.pagerduty", { v0: region });
}

function buildTestRows(connection: Connection): PagerDutyTestRow[] {
  const run = connection.latestRun;
  const byId = new Map((run?.tests ?? []).map((item) => [item.ruleId, item]));
  const rows: PagerDutyTestRow[] = [];
  const seen = new Set<string>();

  for (const shipped of SHIPPED_TESTS) {
    seen.add(shipped.ruleId);
    const live = byId.get(shipped.ruleId);
    if (live && run) {
      rows.push({
        ruleId: live.ruleId,
        title: live.title,
        result: live.outcome,
        coverage: COVERAGE_KINDS[live.coverage],
        coverageReasons: live.coverageReasons,
        checkedAt: run.finishedAt,
        checkId: live.checkId || null,
      });
    } else {
      rows.push({
        ruleId: shipped.ruleId,
        title: shipped.title,
        result: "not_run",
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      });
    }
  }

  for (const live of run?.tests ?? []) {
    if (seen.has(live.ruleId) || !run) continue;
    rows.push({
      ruleId: live.ruleId,
      title: live.title,
      result: live.outcome,
      coverage: COVERAGE_KINDS[live.coverage],
      coverageReasons: live.coverageReasons,
      checkedAt: run.finishedAt,
      checkId: live.checkId || null,
    });
  }

  return rows;
}

function PagerDutyTestsTable({ rows, running }: { rows: readonly PagerDutyTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  // Why the result is short of decided, under the test's title (one chip in the result column).
  const reasonLine = (row: PagerDutyTestRow) => {
    const reason = pagerDutyReasonText(row.coverageReasons);
    return reason ? <Text type="supporting" color="secondary">{reason}</Text> : null;
  };

  const resultCell = (row: PagerDutyTestRow) => (
    <TestResultCell result={row.result} coverage={row.coverage} />
  );

  const checkedTime = (row: PagerDutyTestRow) => (
    row.checkedAt
      ? <DateText value={row.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: PagerDutyTestRow) => (
    row.checkedAt ? (
      (row.checkId ? <TextLink href={evidenceHref(row.checkId)}><DateText value={row.checkedAt} withTime /><VisuallyHidden>{` · ${t("providers.common.openCheck")}`}</VisuallyHidden></TextLink> : <DateText value={row.checkedAt} withTime />)
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );

  const narrowColumns: TableColumn<PagerDutyTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
          {time && <InlineFacts items={[time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<PagerDutyTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {reasonLine(row)}
        </TightStack>
      ),
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.pagerduty.pagerdutyTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.pagerduty.pagerdutyIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.pagerduty.pagerdutyIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The PagerDuty account this workspace reads: its four checks, service on-call coverage, incidents, audit trail, and read-only scopes. */
export default function PagerDutyConnection({ access }: { access: WorkspaceAccess }) {
  const removal = useConnectionRemoval(access, "pagerduty");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(pagerDutyConnectionQuery(access));
  const credentials = useCredentialChange(access, "pagerduty", Boolean(query.data?.configured && !query.data.disconnected));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 401
        ? { kind: "loading" }
        : query.error instanceof ApiError && query.error.status === 403
          ? { kind: "unavailable" }
          : { kind: "error" }
      : { kind: "loading" };

  const writeConnection = useCallback((next: Connection) => {
    queryClient.setQueryData(pagerDutyConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: pagerDutyConnectionKeys.connection(access), exact: true });
  }, [access, queryClient]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runPagerDutyCheck(access),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      schedulePagerDutyCheck(access, intervalHours, enabled),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "pagerduty", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.pagerduty.pagerdutyCheckStarted")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "pagerduty_run_in_progress"
            ? t("providers.pagerduty.aPagerDutyRunIsAlreadyInProgress")
            : error.code === "connector_disconnected"
              ? t("providers.pagerduty.pagerdutyIsDisconnected")
              : error.code === "collection_paused"
                ? t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis")
                : t("providers.pagerduty.thePagerDutyCheckCouldNotStartRightNow");
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(t("providers.pagerduty.pagerdutyIsNotConfiguredForThisWorkspace"));
          refresh();
        } else {
          toast.failed(t("providers.pagerduty.thePagerDutyCheckCouldNotRun"), { retry: runNow });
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
        toast.done(t("providers.pagerduty.pagerdutyIsDisconnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.pagerduty.pagerdutyCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.pagerduty.pagerdutyIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.pagerduty.pagerdutyCouldNotBeReconnected"), { retry: reconnect });
      },
    });
  }, [mutateConnection, toast]);

  const testRows = load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection) : [];

  if (load.kind === "loading") return <WorkspacePending view="pagerduty" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={PAGERDUTY_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={PAGERDUTY_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.pagerduty.couldNotLoadThePagerDutyConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={PAGERDUTY_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="pagerduty"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.pagerduty.onCallCoverageIncidentLifecyclePostIncidentReview")}
          permissions={(
            <PagerDutyAccessRegion
              scopes={connection.scopes}
              configured={false}
              authMode={connection.authMode}
              credentialSource={connection.credentialSource}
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
        label={t("providers.pagerduty.pagerdutyConnectionActions")}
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

  const refreshFailure: RefreshFailure | null = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: () => void query.refetch(),
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.account")}>
          <BreakAtSeparators value={accountLabel(connection)} />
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
      {credentials.isOpen && <ConnectorConnect provider="pagerduty" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.pagerduty.scheduledRunsReadPagerDutyAtThisIntervalIn")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.pagerduty.disconnectPagerDuty")}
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
      mark={PAGERDUTY_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PagerDutyNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.pagerduty.theFourPagerDutyChecksThatRunOnThis")}
      >
        <PagerDutyTestsTable rows={testRows} running={running} />
      </Region>

      <PagerDutyServicesRegion connection={connection} />

      <PagerDutyIncidentsRegion connection={connection} />

      <PagerDutyAuditTrailRegion connection={connection} />

      <PagerDutyAccessRegion
        scopes={connection.scopes}
        configured
        authMode={connection.authMode}
        credentialSource={connection.credentialSource}
      />
    </Page>
  );
}
