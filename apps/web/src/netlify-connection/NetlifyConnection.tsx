import { connectorText } from "../connectors/connectorText";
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
import { netlifyConnectionKeys, netlifyConnectionQuery } from "./queries";
import {
  runNetlifyChecks,
  scheduleNetlifyChecks,
  type NetlifyCheckSummary,
  type NetlifyConnection as Connection,
  type NetlifyRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const NETLIFY_MARK = { kind: "connector", id: "netlify" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Every Netlify rule in display order, shown before the first run records results. */
const NETLIFY_TESTS = [
  { ruleId: "netlify-owner-count", get title() { return connectorText("providers.netlify.netlifyTeamOwnerCountWithinAllowedRange"); } },
  { ruleId: "netlify-owner-roster-approved", get title() { return connectorText("providers.netlify.onlyApprovedAccountsHoldTheNetlifyOwnerRole"); } },
  { ruleId: "netlify-leavers-removed", get title() { return connectorText("providers.netlify.peopleWhoLeftAreRemovedFromNetlifyTeams"); } },
  { ruleId: "netlify-account-audit-log-active", get title() { return connectorText("providers.netlify.netlifyTeamAuditLogIsActive"); } },
  { ruleId: "netlify-site-https-enforced", get title() { return connectorText("providers.netlify.everyActiveNetlifySiteEnforcesHTTPS"); } },
  { ruleId: "netlify-site-tls-certificate-valid", get title() { return connectorText("providers.netlify.everyNetlifyCustomDomainSiteHasAValid"); } },
  { ruleId: "netlify-env-sensitive-vars-marked-secret", get title() { return connectorText("providers.netlify.sensitiveNetlifyEnvironmentVariablesAreMarkedSecret"); } },
  { ruleId: "netlify-env-production-secrets-isolated", get title() { return connectorText("providers.netlify.productionNetlifySecretsAreIsolatedFromNonProduction"); } },
  { ruleId: "netlify-secrets-scanning-not-disabled", get title() { return connectorText("providers.netlify.netlifyBuildTimeSecretScanningIsNotDisabled"); } },
  { ruleId: "netlify-database-backups-current", get title() { return connectorText("providers.netlify.netlifyDatabaseBackupsAreCurrent"); } },
] as const;

type NetlifyTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<NetlifyRun["failure"]>, { title: string; description: string }> = {
  token_unreadable: {
    get title() { return connectorText("providers.common.theAPITokenCouldNotBeRead"); },
    get description() { return connectorText("providers.netlify.nothingWasReadCheckThatOPENCOMPLIANCENETLIFY"); },
  },
  token_refused: {
    get title() { return connectorText("providers.netlify.netlifyRefusedTheAPIToken"); },
    get description() { return connectorText("providers.netlify.nothingWasReadTheTokenMayHaveExpired"); },
  },
};

/** How much of the Netlify team the check read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<NetlifyCheckSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const collectionPausedMessageText = () => connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis");

function buildTestRows(run: NetlifyRun | null): NetlifyTestRow[] {
  if (!run || run.checks.length === 0) {
    return NETLIFY_TESTS.map((test) => ({
      ruleId: test.ruleId,
      title: test.title,
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    }));
  }
  const byId = new Map(run.checks.map((check) => [check.ruleId, check]));
  const seen = new Set<string>();
  const rows: NetlifyTestRow[] = [];

  const toRow = (check: NetlifyCheckSummary): NetlifyTestRow => ({
    ruleId: check.ruleId,
    title: check.title,
    result: check.outcome,
    coverage: COVERAGE_KINDS[check.coverage],
    coverageReasons: check.coverageReasons,
    checkedAt: run.finishedAt,
    checkId: check.checkId,
  });

  for (const known of NETLIFY_TESTS) {
    const check = byId.get(known.ruleId);
    seen.add(known.ruleId);
    if (check) {
      rows.push(toRow(check));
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
  for (const check of run.checks) {
    if (!seen.has(check.ruleId)) {
      seen.add(check.ruleId);
      rows.push(toRow(check));
    }
  }
  return rows;
}

/**
 * The one notice the page shows, the most pressing first: a refresh that failed and left the
 * last result on screen, a disconnected connection, a run that read nothing, a role permission
 * Netlify did not allow, or the token-privilege warning for Netlify Personal Access Tokens.
 */
function PageNotice({ connection, missingPermissions, refreshFailure }: {
  connection: Connection;
  missingPermissions: readonly string[];
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.netlify.netlifyDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title={t("providers.netlify.netlifyIsDisconnected")}
        description={<>{t("providers.netlify.scheduledRunsAreStoppedAndEarlierResultsStay7")} <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunChecksAgain")}</>} />
    );
  }
  const run = connection.latestRun;
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner status="warning" role="status" title={t("providers.netlify.netlifyDidNotAllow", { v0: missingPermissions.join(", ") })}
        description={t("providers.netlify.checksThatNeedMissingRolePermissionsRecordInsufficient")} />
    );
  }
  if (connection.readOnlyWarning.trim().length > 0) {
    return (
      <Banner status="warning" role="status" title={t("providers.netlify.netlifyTokensAreNotReadOnly")}
        description={connection.readOnlyWarning} />
    );
  }
  return null;
}

function NetlifyTestsTable({ rows, running }: { rows: readonly NetlifyTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: NetlifyTestRow) => (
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
  const checkedTime = (row: NetlifyTestRow) => (
    row.checkedAt
      ? <DateText value={row.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );
  const checkedCell = (row: NetlifyTestRow) => (
    row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );
  const narrowColumns: TableColumn<NetlifyTestRow>[] = [{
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
  const columns: TableColumn<NetlifyTestRow>[] = [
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
      aria-label={t("providers.netlify.netlifyTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The Netlify team this workspace reads with a Personal Access Token: its tests, schedule and access. */
export default function NetlifyConnection({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(netlifyConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => queryClient.setQueryData(netlifyConnectionKeys.connection(access), connection),
    [access, queryClient],
  );
  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: netlifyConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );
  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runNetlifyChecks(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleNetlifyChecks(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "netlify", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        // An ended session or a refusal goes to sign-in or refusal through the query client's session scope.
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.code === "netlify_run_in_progress") {
          toast.failed(t("providers.common.aRunIsAlreadyInProgress2"));
          refresh();
        } else if (error instanceof ApiError && error.code === "connector_disconnected") {
          toast.failed(t("providers.netlify.netlifyIsDisconnected"));
          refresh();
        } else if (error instanceof ApiError && error.code === "collection_paused") {
          toast.failed(collectionPausedMessageText());
          refresh();
        } else if (error instanceof ApiError && error.status === 404) {
          toast.failed(t("providers.netlify.netlifyIsNotSetUpOnThisServer"));
          refresh();
        } else {
          toast.failed(t("providers.netlify.theNetlifyChecksCouldNotRun"), { retry: runNow });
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
          ? t("providers.netlify.netlifyIsDisconnected")
          : error instanceof ApiError && error.code === "collection_paused"
            ? collectionPausedMessageText()
            : error instanceof ApiError && error.status === 404
              ? t("providers.netlify.netlifyIsNotSetUpOnThisServer")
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
        toast.done(t("providers.netlify.netlifyIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.code === "collection_paused") {
          setDisconnectError(collectionPausedMessageText());
          refresh();
        } else {
          setDisconnectError(t("providers.netlify.netlifyCouldNotBeDisconnectedTryAgain"));
        }
      },
    });
  }, [mutateConnection, refresh, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.netlify.netlifyIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.code === "collection_paused") {
          toast.failed(collectionPausedMessageText());
          refresh();
        } else {
          toast.failed(t("providers.netlify.netlifyCouldNotBeReconnectedTryAgain"));
        }
      },
    });
  }, [mutateConnection, refresh, toast]);

  const testRows = load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection.latestRun) : [];

  if (load.kind === "loading") return <WorkspacePending view="netlify" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={NETLIFY_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.netlify.couldNotLoadTheNetlifyConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={NETLIFY_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="netlify"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.netlify.netlifySecurityChecksCannotRunUntilAnAdministrator")}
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
        <Button label={t("providers.common.enableSchedule")} variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button label={runLabel} variant="secondary" isLoading={starting || running}
        isDisabled={starting || running || disconnected} onClick={runNow} />
      <PageHeaderMenu label={t("providers.netlify.netlifyConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
          {
            label: t("providers.common.disableSchedule"), isDisabled: savingSchedule,
            onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
          },
          { type: "divider" as const },
        ] : []),
        ...connectionHeaderLinks,
        { type: "divider" as const },
        ...(disconnected
          ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
          : [{
            label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
      ]} />
    </>
  );

  const run = connection.latestRun;
  const missingPermissions = connection.permissions
    .filter((permission) => permission.granted === false)
    .map((permission) => permission.permission);
  const refreshFailure = query.isRefetchError
    ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh }
    : null;
  const higherNoticeShown = Boolean(refreshFailure || connection.disconnected || run?.failure || missingPermissions.length > 0);
  const accessDescription = higherNoticeShown && connection.readOnlyWarning.trim().length > 0
    ? connection.readOnlyWarning
    : t("providers.netlify.theNetlifyTeamRolePermissionsEachReadNeeds");

  const notice = (
    <PageNotice
      connection={connection}
      missingPermissions={missingPermissions}
      refreshFailure={refreshFailure}
    />
  );

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.team")}>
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
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle={t("providers.common.scheduledRunsReadTheTeamAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.netlify.disconnectNetlify")}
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
      mark={NETLIFY_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={run === null
          ? running
            ? t("providers.common.theFirstRunIsInProgressResultsAppear")
            : scheduleOn
              ? t("providers.netlify.noResultsYetTheFirstScheduledRunRecords")
              : t("providers.netlify.noResultsYetRunNowOrEnableThe")
          : t("providers.netlify.latestResultsForTheTeamOpenATest")}>
        <NetlifyTestsTable rows={testRows} running={running} />
      </Region>

      <Region title={t("providers.common.access")} description={accessDescription}>
        <Rows aria-label={t("providers.netlify.netlifyAccess")}>
          {connection.permissions.map((permission) => (
            <ListItem
              key={permission.permission}
              label={<Text weight="semibold">{permission.permission}</Text>}
              description={permission.purpose}
              endContent={(
                <LifecycleText
                  kind="connector_scope"
                  state={permission.granted === null ? "unchecked" : permission.granted ? "granted" : "missing"}
                />
              )}
            />
          ))}
        </Rows>
      </Region>
    </Page>
  );
}
