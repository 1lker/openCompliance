import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineRow,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { supabaseConnectionKeys, supabaseConnectionQuery } from "./queries";
import {
  runSupabaseChecks,
  scheduleSupabaseChecks,
  type SupabaseCheckSummary,
  type SupabaseConnection as Connection,
  type SupabaseRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const SUPABASE_MARK = { kind: "connector", id: "supabase" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Canonical Supabase security checks in catalog order. */
const SUPABASE_TESTS = [
  {
    ruleId: "supabase-org-admins-mfa",
    get title() { return connectorText("providers.supabase.supabaseOrganizationOwnersAndAdministratorsHaveMFAEnabled"); },
  },
  {
    ruleId: "supabase-org-members-mfa",
    get title() { return connectorText("providers.supabase.everySupabaseOrganizationMemberHasMFAEnabled"); },
  },
  {
    ruleId: "supabase-org-leavers-removed",
    get title() { return connectorText("providers.supabase.peopleRecordedAsHavingLeftInHRAre"); },
  },
  {
    ruleId: "supabase-network-restrictions-applied",
    get title() { return connectorText("providers.supabase.databaseNetworkRestrictionsBlockUnrestrictedInternetAccess"); },
  },
  {
    ruleId: "supabase-ssl-enforcement-enabled",
    get title() { return connectorText("providers.supabase.postgresSSLTLSEnforcementIsEnabledAndApplied"); },
  },
  {
    ruleId: "supabase-database-backups-enabled",
    get title() { return connectorText("providers.supabase.automatedDatabaseBackupsAreActiveAndCompletingWithout"); },
  },
  {
    ruleId: "supabase-security-advisor-rls-protected",
    get title() { return connectorText("providers.supabase.rowLevelSecurityAndDataAPIExposureChecks"); },
  },
  {
    ruleId: "supabase-security-advisor-no-critical-findings",
    get title() { return connectorText("providers.supabase.noUnresolvedERRORLevelSupabaseSecurityAdvisorFindings"); },
  },
  {
    ruleId: "supabase-storage-buckets-not-public",
    get title() { return connectorText("providers.supabase.noUnapprovedSupabaseStorageBucketIsPubliclyAccessible"); },
  },
  {
    ruleId: "supabase-database-pitr-enabled",
    get title() { return connectorText("providers.supabase.pointInTimeRecoveryPITRIsActiveAnd"); },
  },
  {
    ruleId: "supabase-auth-mfa-enabled",
    get title() { return connectorText("providers.supabase.projectSupabaseAuthEnablesMFAEnrollmentAndVerification"); },
  },
] as const;

type SupabaseTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<SupabaseRun["failure"]>, { title: string; description: string }> = {
  token_unreadable: {
    get title() { return connectorText("providers.supabase.theScopedPersonalAccessTokenCouldNotBe"); },
    get description() { return connectorText("providers.supabase.nothingWasReadCheckThatOPENCOMPLIANCESUPABASE"); },
  },
  token_refused: {
    get title() { return connectorText("providers.supabase.supabaseRefusedTheScopedPersonalAccessToken"); },
    get description() { return connectorText("providers.supabase.nothingWasReadTheTokenMayHaveExpired2"); },
  },
};

/** How much of the organization a check read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<SupabaseCheckSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const COLLECTION_PAUSED_MESSAGE =
  connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis");

function buildTestRows(run: SupabaseRun | null): SupabaseTestRow[] {
  const byRule = new Map((run?.checks ?? []).map((check) => [check.ruleId, check]));
  const seen = new Set<string>();
  const rows: SupabaseTestRow[] = [];

  const fromCheck = (check: SupabaseCheckSummary, finishedAt: string, fallbackTitle: string): SupabaseTestRow => ({
    ruleId: check.ruleId,
    title: check.title || fallbackTitle,
    result: check.outcome,
    coverage: COVERAGE_KINDS[check.coverage],
    coverageReasons: check.coverageReasons,
    checkedAt: finishedAt,
    checkId: check.checkId || null,
  });

  for (const known of SUPABASE_TESTS) {
    seen.add(known.ruleId);
    const check = byRule.get(known.ruleId);
    if (check && run) {
      rows.push(fromCheck(check, run.finishedAt, known.title));
    } else {
      rows.push({
        ruleId: known.ruleId,
        title: known.title,
        result: "not_run",
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      });
    }
  }
  if (run) {
    for (const check of run.checks) {
      if (!seen.has(check.ruleId)) {
        seen.add(check.ruleId);
        rows.push(fromCheck(check, run.finishedAt, check.ruleId));
      }
    }
  }
  return rows;
}

/**
 * The one notice the page shows, the most pressing first: a refresh failure that left earlier
 * results on screen, a disconnected connection, a run that read nothing, then permissions
 * Supabase did not grant.
 */
function PageNotice({ connection, refreshFailure }: {
  connection: Connection;
  refreshFailure: { loadedAt: string | null; retry: () => void } | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  const run = connection.latestRun;
  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);

  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.supabase.supabaseDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt ?? undefined}
        description={refreshFailure.loadedAt ? undefined : t("providers.common.tryAgain")}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.supabase.supabaseIsDisconnected")}
        description={
          <>
            {t("providers.supabase.scheduledRunsAreStoppedAndEarlierResultsStay11")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunChecksAgain")}
          </>
        }
      />
    );
  }
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.supabase.supabaseDidNotGrant", { v0: missingPermissions.join(", ") })}
        description={t("providers.supabase.checksThatNeedItRecordInsufficientEvidenceUntil")}
      />
    );
  }
  return null;
}

function SupabaseTestsTable({ rows, running }: { rows: readonly SupabaseTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: SupabaseTestRow) => (
    <TightStack>
      <CheckResultBadge result={row.result} />
      {row.coverage && (
        <CoverageText
          coverage={row.coverage}
          detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons) : undefined}
        />
      )}
    </TightStack>
  );
  const checkedTime = (row: SupabaseTestRow) => (
    row.checkedAt
      ? <DateText value={row.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );
  const checkedCell = (row: SupabaseTestRow) => (
    row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );
  const narrowColumns: TableColumn<SupabaseTestRow>[] = [{
    key: "test",
    header: t("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<SupabaseTestRow>[] = [
    {
      key: "test",
      header: t("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    { key: "result", header: t("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: t("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.supabase.supabaseTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The Supabase organization this workspace reads with a read-only Scoped Personal Access Token. */
export default function SupabaseConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(supabaseConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(supabaseConnectionKeys.connection(access), connection);
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: supabaseConnectionKeys.connection(access), exact: true });
    },
    [access, queryClient],
  );
  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runSupabaseChecks(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleSupabaseChecks(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "supabase", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        // An ended session or a refusal goes to sign-in or refusal through the query client's session scope.
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.code === "supabase_run_in_progress") {
          toast.failed(t("providers.common.aRunIsAlreadyInProgress2"));
          refresh();
        } else if (error instanceof ApiError && error.code === "connector_disconnected") {
          toast.failed(t("providers.supabase.supabaseIsDisconnected"));
          refresh();
        } else if (error instanceof ApiError && error.code === "collection_paused") {
          toast.failed(COLLECTION_PAUSED_MESSAGE);
          refresh();
        } else if (error instanceof ApiError && error.status === 404) {
          toast.failed(t("providers.supabase.noSupabaseOrganizationIsConnectedToThisWorkspace"));
          refresh();
        } else {
          toast.failed(t("providers.supabase.theSupabaseChecksCouldNotRun"), { retry: runNow });
        }
      },
    });
  }, [startRun, refresh, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  /** Saves the schedule on or off. The dialog shows its own failure; Disable schedule has no form, so a toast says it. */
  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "connector_disconnected"
          ? t("providers.supabase.supabaseIsDisconnected")
          : error instanceof ApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : error instanceof ApiError && error.status === 404
              ? t("providers.supabase.noSupabaseOrganizationIsConnectedToThisWorkspace")
              : t("providers.common.theScheduleCouldNotBeSavedTryAgain");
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
        toast.done(t("providers.supabase.supabaseIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "collection_paused"
          ? COLLECTION_PAUSED_MESSAGE
          : t("providers.supabase.supabaseCouldNotBeDisconnectedTryAgain");
        setDisconnectError(message);
        refresh();
      },
    });
  }, [mutateConnection, toast, refresh]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.supabase.supabaseIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "collection_paused"
          ? COLLECTION_PAUSED_MESSAGE
          : t("providers.supabase.supabaseCouldNotBeReconnectedTryAgain");
        toast.failed(message);
        refresh();
      },
    });
  }, [mutateConnection, toast, refresh]);

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildTestRows(load.connection.latestRun)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="supabase" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={SUPABASE_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.supabase.couldNotLoadTheSupabaseConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={SUPABASE_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="supabase"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.supabase.supabaseSecurityChecksCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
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
      <PageHeaderMenu label={t("providers.supabase.supabaseConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
          {
            label: t("providers.common.disableSchedule"),
            isDisabled: savingSchedule,
            onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
          },
          { type: "divider" as const },
        ] : []),
        ...connectionHeaderLinks,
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
      ]} />
    </>
  );

  const run = connection.latestRun;
  const refreshFailure = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: refresh,
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.organization")}>
          {connection.target ? <MachineText>{connection.target}</MachineText> : t("providers.common.notAvailable")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {connection.running ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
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
          subtitle={t("providers.common.scheduledRunsReadTheOrganizationAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.supabase.disconnectSupabase")}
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
      mark={SUPABASE_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PageNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : t("providers.common.tests2", { v0: formatCount(testRows.length) })}
        description={run === null
          ? running
            ? t("providers.common.theFirstRunIsInProgressResultsAppear")
            : scheduleOn
              ? t("providers.common.noResultYetTheFirstScheduledRunRecords2")
              : t("providers.common.noResultYetRunNowOrEnableThe3")
          : t("providers.supabase.theLatestResultForEachSupabaseSecurityCheck")}
      >
        <SupabaseTestsTable rows={testRows} running={running} />
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.supabase.theReadOnlyScopedPersonalAccessTokenPermissions")}
      >
        <Rows aria-label={t("providers.supabase.supabaseAccess")}>
          {connection.permissions.map((item) => (
            <ListItem
              key={item.permission}
              label={<MachineText>{item.permission}</MachineText>}
              description={item.purpose}
              endContent={
                <LifecycleText
                  kind="connector_scope"
                  state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
                />
              }
            />
          ))}
        </Rows>
      </Region>
    </Page>
  );
}
