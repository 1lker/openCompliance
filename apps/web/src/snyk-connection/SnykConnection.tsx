import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { hasCompleteCollection } from "../connectors/runCoverage";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError, isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, MachineText, Page, PageHeaderMenu, Region, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { snykConnectionKeys, snykConnectionQuery } from "./queries";
import SnykNotice, { parameterLabel, type RefreshFailure } from "./SnykNotice";
import {
  hasUnsetDeadlines,
  hasUnsetScanWindow,
  isRepositoriesUnreadable,
  isScanCoverageIncompleteForSla,
  SnykAccessRegion,
  SnykFindingsRegion,
  SnykRepositoriesRegion,
  SnykTestsTable,
  syncSummaryText,
  type SnykTestRow,
} from "./SnykTables";
import {
  MONITORED_RULE_ID,
  saveSnykSchedule,
  SLA_RULE_ID,
  triggerSnykRun,
  type SnykConnection as Connection,
  type SnykTestSummary,
} from "./transport";

const SNYK_MARK = { kind: "connector", id: "snyk" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };

const SHIPPED_TESTS = [
  {
    ruleId: MONITORED_RULE_ID,
    title: "In-scope repositories actively scanned by Snyk",
  },
  {
    ruleId: SLA_RULE_ID,
    title: "Critical and high Snyk findings fixed within deadline",
  },
] as const;

const COVERAGE_KINDS: Record<SnykTestSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function orgScopeText(connection: Connection): string | null {
  const orgs = connection.latestRun?.orgs ?? [];
  if (connection.orgId) {
    const pinned = orgs.find((org) => org.id === connection.orgId);
    return pinned ? pinned.name : "Pinned organization";
  }
  if (orgs.length === 1) return orgs[0]!.name;
  if (orgs.length > 1) return `${orgs.length} organizations`;
  return null;
}

function testSummaryText(ruleId: string, connection: Connection): string | null {
  const run = connection.latestRun;
  if (!run || run.failure) return null;
  if (ruleId === MONITORED_RULE_ID) {
    if (isRepositoriesUnreadable(run.monitored)) return null;
    if (run.monitored.inScopeRepositories === 0) return "No repositories in scope";
    if (hasUnsetScanWindow(run.monitored)) return "Scan window not set";
    if (
      !hasCompleteCollection(run.monitored)
      && run.monitored.monitoredRecent === 0
      && run.monitored.notDecided === run.monitored.inScopeRepositories
    ) {
      return null;
    }
    return `${run.monitored.monitoredRecent} of ${run.monitored.inScopeRepositories} recent`;
  }
  if (ruleId === SLA_RULE_ID) {
    const overdue = run.sla.overdueCritical + run.sla.overdueHigh;
    if (overdue > 0) return overdue === 1 ? "1 finding past deadline" : `${overdue} findings past deadline`;
    if (!hasCompleteCollection(run.sla)) return null;
    if (run.sla.inScopeRepositories === 0) return "No repositories in scope";
    const open = run.sla.openCritical + run.sla.openHigh;
    if (open > 0) {
      if (hasUnsetDeadlines(run.sla)) {
        return open === 1 ? "1 open · deadline not set" : `${open} open · deadline not set`;
      }
      if (hasUnsetScanWindow(run.sla)) {
        return open === 1 ? "1 open · scan window not set" : `${open} open · scan window not set`;
      }
      if (run.sla.outcome === "passed") {
        return open === 1 ? "1 open within deadline" : `${open} open within deadline`;
      }
      return open === 1 ? "1 open · scan coverage incomplete" : `${open} open · scan coverage incomplete`;
    }
    if (hasUnsetScanWindow(run.sla)) return "Scan window not set";
    if (isScanCoverageIncompleteForSla(run.sla) || run.sla.outcome !== "passed") {
      return "Scan coverage incomplete";
    }
    return "No open critical or high findings";
  }
  return null;
}

function buildTestRows(connection: Connection): SnykTestRow[] {
  const run = connection.latestRun;
  const byId = new Map((run?.tests ?? []).map((item) => [item.ruleId, item]));
  const rows: SnykTestRow[] = [];
  const seen = new Set<string>();

  const toRow = (ruleId: string, fallbackTitle: string): SnykTestRow => {
    const live = byId.get(ruleId);
    if (live && run) {
      const unsetSettings = live.coverageReasons.includes("setting_not_set") && live.missingParameters.length > 0
        ? live.missingParameters.map(parameterLabel)
        : undefined;
      return {
        ruleId: live.ruleId,
        title: live.title || fallbackTitle,
        summary: testSummaryText(live.ruleId, connection),
        result: live.outcome,
        coverage: COVERAGE_KINDS[live.coverage],
        coverageReasons: live.coverageReasons,
        unsetSettings,
        checkedAt: run.finishedAt,
        checkId: live.checkId || null,
      };
    }
    return {
      ruleId,
      title: fallbackTitle,
      summary: null,
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const shipped of SHIPPED_TESTS) {
    seen.add(shipped.ruleId);
    rows.push(toRow(shipped.ruleId, shipped.title));
  }
  for (const live of run?.tests ?? []) {
    if (seen.has(live.ruleId)) continue;
    seen.add(live.ruleId);
    rows.push(toRow(live.ruleId, live.title));
  }
  return rows;
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return "Snyk is disconnected.";
    if (error.code === "invalid_schedule_interval") return "Enter a whole number from 1 to 168 hours.";
    if (error.status === 404 || error.code === "not_found") {
      return "Snyk is not configured for this workspace.";
    }
  }
  return enabled ? "The schedule could not be saved. Try again." : "The schedule could not be turned off. Try again.";
}

/** The Snyk Enterprise connection this workspace reads: its two checks, scanned repositories, findings, and read-only access. */
export default function SnykConnection({ access }: { access: WorkspaceAccess }) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(snykConnectionQuery(access));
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
    queryClient.setQueryData(snykConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: snykConnectionKeys.connection(access), exact: true });
  }, [access, queryClient]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => triggerSnykRun(access),
    onSuccess: writeConnection,
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => saveSnykSchedule(access, intervalHours, enabled),
    onSuccess: writeConnection,
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "snyk", connected),
    onSuccess: refresh,
  });

  const runNow = useCallback(() => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          if (error.code === "snyk_run_in_progress") {
            toast.failed("A Snyk run is already in progress.");
          } else if (error.code === "connector_disconnected") {
            toast.failed("Snyk is disconnected.");
          } else if (error.code === "collection_paused") {
            toast.failed("Collection is paused until an administrator confirms this restored installation.");
          } else {
            toast.failed("The Snyk check could not start right now.");
          }
          refresh();
          return;
        }
        if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed("Snyk is not configured for this workspace.");
          refresh();
          return;
        }
        toast.failed("The Snyk check could not run.", { retry: runNow });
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
        toast.done("Snyk is disconnected.");
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError("Snyk could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Snyk is connected again."),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed("Snyk could not be reconnected.", { retry: reconnect });
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection) : []),
    [load],
  );

  if (load.kind === "loading") return <WorkspacePending view="snyk" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={SNYK_MARK} actions={null}>
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>The Snyk connection is unavailable</Heading>}
          description="Only an operator of this workspace can see the Snyk connection."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={SNYK_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Snyk connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => void query.refetch()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={SNYK_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Snyk"
          labelledBy={headingId}
          access={access}
          consequence="Repository scan coverage and critical or high remediation deadline checks cannot run until the server administrator connects a Snyk Enterprise Service Account API token."
        />
        {connection.permissions.length > 0 && (
          <SnykAccessRegion permissions={connection.permissions} configured={false} />
        )}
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
        label="Snyk connection actions"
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

  const run = connection.latestRun;
  const completedRun = run && !run.failure ? run : null;
  const vulnerabilitySync = completedRun?.vulnerabilitySync ?? null;
  const findingsIncomplete = completedRun !== null && !hasCompleteCollection(completedRun.sla);
  const orgScope = orgScopeText(connection);

  const refreshFailure: RefreshFailure | null = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: () => void query.refetch(),
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Region">
          {connection.region ? (
            <TightStack>
              <MachineText>{connection.region}</MachineText>
              {orgScope && <Text type="supporting" color="secondary">{orgScope}</Text>}
            </TightStack>
          ) : "Not available"}
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : run
              ? <DateText value={run.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? "Stopped" : "Not scheduled"}
        </MetadataListItem>
        {vulnerabilitySync && (
          <MetadataListItem label="Vulnerability register">
            {syncSummaryText(vulnerabilitySync)}
          </MetadataListItem>
        )}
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
          subtitle="Scheduled runs read Snyk at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Snyk?"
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
      mark={SNYK_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<SnykNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="Every test that runs on Snyk. Open a test to inspect its history or settings."
      >
        <SnykTestsTable rows={testRows} running={running} />
      </Region>

      <SnykRepositoriesRegion
        parameters={connection.parameters}
        monitored={completedRun?.monitored ?? null}
        findingsIncomplete={findingsIncomplete}
        hasRun={run !== null}
        disconnected={disconnected}
      />

      <SnykFindingsRegion
        parameters={connection.parameters}
        sla={completedRun?.sla ?? null}
        hasRun={run !== null}
        disconnected={disconnected}
      />

      <SnykAccessRegion permissions={connection.permissions} configured />
    </Page>
  );
}
