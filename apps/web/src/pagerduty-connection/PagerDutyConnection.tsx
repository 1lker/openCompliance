import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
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
  PageHeaderMenu,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import PagerDutyAccessRegion, { authModeLabel } from "./PagerDutyAccessRegion";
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
    title: "PagerDuty services have active on-call schedules and escalation policies",
  },
  {
    ruleId: INCIDENT_TIMINGS_RULE_ID,
    title: "PagerDuty incidents record acknowledgement and resolution times",
  },
  {
    ruleId: POST_INCIDENT_REVIEWS_RULE_ID,
    title: "PagerDuty major incidents have completed post-incident reviews and follow-ups",
  },
  {
    ruleId: AUDIT_TRAIL_RULE_ID,
    title: "PagerDuty account audit trail is enabled and readable",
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
    .map((reason) => (reason === "out_of_licence" ? "Not on this plan" : reasonText([reason])))
    .join(", ");
}

function accountLabel(connection: Connection): string {
  const region = connection.region === "eu" ? "EU" : "US";
  if (connection.subdomain) {
    const host = connection.region === "eu"
      ? `${connection.subdomain}.eu.pagerduty.com`
      : `${connection.subdomain}.pagerduty.com`;
    return `${host} (${region})`;
  }
  if (connection.targetId) {
    return `${connection.targetId.replace(/^https?:\/\//, "")} (${region})`;
  }
  return `PagerDuty (${region})`;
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
  const resultCell = (row: PagerDutyTestRow) => (
    <TightStack>
      <CheckResultBadge result={row.result} />
      {row.coverage && (
        <CoverageText
          coverage={row.coverage}
          detail={pagerDutyReasonText(row.coverageReasons)}
        />
      )}
    </TightStack>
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
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const narrowColumns: TableColumn<PagerDutyTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {time && <InlineFacts items={[time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<PagerDutyTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>,
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="PagerDuty tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return "PagerDuty is disconnected.";
    if (error.code === "invalid_schedule_interval") return "Enter a whole number from 1 to 168 hours.";
    if (error.status === 404 || error.code === "not_found") {
      return "PagerDuty is not configured for this workspace.";
    }
  }
  return enabled ? "The schedule could not be saved. Try again." : "The schedule could not be turned off. Try again.";
}

/** The PagerDuty account this workspace reads: its four checks, service on-call coverage, incidents, audit trail, and read-only scopes. */
export default function PagerDutyConnection({ access }: { access: WorkspaceAccess }) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(pagerDutyConnectionQuery(access));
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
      onSuccess: () => toast.done("PagerDuty check started"),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "pagerduty_run_in_progress"
            ? "A PagerDuty run is already in progress."
            : error.code === "connector_disconnected"
              ? "PagerDuty is disconnected."
              : error.code === "collection_paused"
                ? "Collection is paused until an administrator confirms this restored installation."
                : "The PagerDuty check could not start right now.";
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed("PagerDuty is not configured for this workspace.");
          refresh();
        } else {
          toast.failed("The PagerDuty check could not run.", { retry: runNow });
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
        toast.done("PagerDuty is disconnected.");
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError("PagerDuty could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("PagerDuty is connected again."),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed("PagerDuty could not be reconnected.", { retry: reconnect });
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection) : []),
    [load],
  );

  if (load.kind === "loading") return <WorkspacePending view="pagerduty" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={PAGERDUTY_MARK} actions={null}>
        <Banner
          status="warning"
          title="The PagerDuty connection is not available"
          description="Only an operator of this workspace can see the PagerDuty connection."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={PAGERDUTY_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the PagerDuty connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => void query.refetch()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={PAGERDUTY_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="PagerDuty"
          labelledBy={headingId}
          access={access}
          consequence="On-call coverage, incident lifecycle, post-incident review and audit trail checks cannot run until the server administrator connects a PagerDuty account with an operator-managed API key or OAuth client secret file."
        />
        <PagerDutyAccessRegion
          scopes={connection.scopes}
          configured={false}
          authMode={connection.authMode}
          credentialSource={connection.credentialSource}
          region={connection.region}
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
        label="PagerDuty connection actions"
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
          { label: "Refresh", onClick: refresh },
          { type: "divider" as const },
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

  const refreshFailure: RefreshFailure | null = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: () => void query.refetch(),
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Account">
          <BreakAtSeparators value={accountLabel(connection)} />
        </MetadataListItem>
        <MetadataListItem label="Credentials">
          {connection.credentialSource ?? authModeLabel(connection.authMode)}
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
          subtitle="Scheduled runs read PagerDuty at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect PagerDuty?"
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
      mark={PAGERDUTY_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PagerDutyNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="The four PagerDuty checks that run on this account. Open a test to inspect its history or change its settings."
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
        region={connection.region}
      />
    </Page>
  );
}
