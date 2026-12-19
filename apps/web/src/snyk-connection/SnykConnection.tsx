import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError, isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, MachineText, Page, PageFailure, PageHeaderMenu, Region, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { snykConnectionKeys, snykConnectionQuery } from "./queries";
import SnykNotice, { hasObservedOrgData, parameterLabel, type RefreshFailure } from "./SnykNotice";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";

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
    get title() { return connectorText("providers.snyk.inScopeRepositoriesActivelyScannedBySnyk"); },
  },
  {
    ruleId: SLA_RULE_ID,
    get title() { return connectorText("providers.snyk.criticalAndHighSnykFindingsFixedWithinDeadline"); },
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
    return pinned ? pinned.name : connectorText("providers.snyk.pinnedOrganization");
  }
  if (orgs.length === 1) return orgs[0]!.name;
  if (orgs.length > 1) return connectorText("providers.snyk.organizations", { v0: connectorCount(orgs.length) });
  return null;
}

function testSummaryText(ruleId: string, connection: Connection): string | null {
  const run = connection.latestRun;
  if (!run || (run.failure && !hasObservedOrgData(run))) return null;
  if (ruleId === MONITORED_RULE_ID) {
    if (isRepositoriesUnreadable(run.monitored)) return null;
    if (run.monitored.inScopeRepositories === 0) return connectorText("providers.snyk.noRepositoriesInScope");
    if (hasUnsetScanWindow(run.monitored)) return connectorText("providers.snyk.scanWindowNotSet");
    if (
      run.monitored.monitoredRecent === 0
      && run.monitored.notDecided === run.monitored.inScopeRepositories
    ) {
      return null;
    }
    return connectorText("providers.snyk.ofRecent", { v0: connectorCount(run.monitored.monitoredRecent), v1: connectorCount(run.monitored.inScopeRepositories) });
  }
  if (ruleId === SLA_RULE_ID) {
    const overdue = run.sla.overdueCritical + run.sla.overdueHigh;
    if (overdue > 0) return connectorText("providers.snyk.findingsPastDeadline", { count: overdue, amount: connectorCount(overdue) });
    if (!hasCompleteCollection(run.sla)) return null;
    if (run.sla.inScopeRepositories === 0) return connectorText("providers.snyk.noRepositoriesInScope");
    const open = run.sla.openCritical + run.sla.openHigh;
    if (open > 0) {
      if (hasUnsetDeadlines(run.sla)) {
        return connectorText("providers.snyk.openDeadlineNotSet", { count: open, amount: connectorCount(open) });
      }
      if (hasUnsetScanWindow(run.sla)) {
        return connectorText("providers.snyk.openScanWindowNotSet", { count: open, amount: connectorCount(open) });
      }
      if (run.sla.outcome === "passed") {
        return connectorText("providers.snyk.openWithinDeadline", { count: open, amount: connectorCount(open) });
      }
      return connectorText("providers.snyk.openScanCoverageIncomplete", { count: open, amount: connectorCount(open) });
    }
    if (hasUnsetScanWindow(run.sla)) return connectorText("providers.snyk.scanWindowNotSet");
    if (isScanCoverageIncompleteForSla(run.sla) || run.sla.outcome !== "passed") {
      return connectorText("providers.snyk.scanCoverageIncomplete");
    }
    return connectorText("providers.snyk.noOpenCriticalOrHighFindings");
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
    if (error.code === "connector_disconnected") return connectorText("providers.snyk.snykIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.snyk.snykIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The Snyk Enterprise connection this workspace reads: its two checks, scanned repositories, findings, and read-only access. */
export default function SnykConnection({ access }: { access: WorkspaceAccess }) {
  const removal = useConnectionRemoval(access, "snyk");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(snykConnectionQuery(access));
  const credentials = useCredentialChange(access, "snyk", Boolean(query.data?.configured && !query.data.disconnected && query.data.orgId));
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
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          if (error.code === "snyk_run_in_progress") {
            toast.failed(t("providers.snyk.aSnykRunIsAlreadyInProgress"));
          } else if (error.code === "connector_disconnected") {
            toast.failed(t("providers.snyk.snykIsDisconnected"));
          } else if (error.code === "collection_paused") {
            toast.failed(t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"));
          } else {
            toast.failed(t("providers.snyk.theSnykCheckCouldNotStartRightNow"));
          }
          refresh();
          return;
        }
        if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(t("providers.snyk.snykIsNotConfiguredForThisWorkspace"));
          refresh();
          return;
        }
        toast.failed(t("providers.snyk.theSnykCheckCouldNotRun"), { retry: runNow });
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
        toast.done(t("providers.snyk.snykIsDisconnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.snyk.snykCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.snyk.snykIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.snyk.snykCouldNotBeReconnected"), { retry: reconnect });
      },
    });
  }, [mutateConnection, toast]);

  const testRows = load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection) : [];

  if (load.kind === "loading") return <WorkspacePending view="snyk" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={SNYK_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={SNYK_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.snyk.couldNotLoadTheSnykConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={SNYK_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="snyk"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.snyk.repositoryScanCoverageAndCriticalOrHighRemediation")}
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
        label={t("providers.snyk.snykConnectionActions")}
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

  const run = connection.latestRun;
  const observedRun = run && (!run.failure || hasObservedOrgData(run)) ? run : null;
  const vulnerabilitySync = observedRun?.vulnerabilitySync ?? null;
  const findingsIncomplete = observedRun !== null && !hasCompleteCollection(observedRun.sla);
  const orgScope = orgScopeText(connection);

  const refreshFailure: RefreshFailure | null = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: () => void query.refetch(),
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.region")}>
          {connection.region ? (
            <TightStack>
              <MachineText>{connection.region}</MachineText>
              {orgScope && <Text type="supporting" color="secondary">{orgScope}</Text>}
            </TightStack>
          ) : t("providers.common.notAvailable")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : run
              ? <DateText value={run.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
        </MetadataListItem>
        {vulnerabilitySync && (
          <MetadataListItem label={t("providers.snyk.vulnerabilityRegister")}>
            {syncSummaryText(vulnerabilitySync)}
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="snyk" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.snyk.scheduledRunsReadSnykAtThisIntervalIn")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.snyk.disconnectSnyk")}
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
      mark={SNYK_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<SnykNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
      >
        <SnykTestsTable rows={testRows} running={running} />
      </Region>

      <SnykRepositoriesRegion
        parameters={connection.parameters}
        monitored={observedRun?.monitored ?? null}
        findingsIncomplete={findingsIncomplete}
        hasRun={run !== null}
        disconnected={disconnected}
      />

      <SnykFindingsRegion
        parameters={connection.parameters}
        sla={observedRun?.sla ?? null}
        hasRun={run !== null}
        disconnected={disconnected}
      />

      <SnykAccessRegion permissions={connection.permissions} />
    </Page>
  );
}
