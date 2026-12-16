import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { connectionHeaderLinks } from "../connectors/connectionMenu";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { useIsNarrow } from "../ui/breakpoints";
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
import { vercelConnectionKeys, vercelConnectionQuery } from "./queries";
import {
  runVercelChecks,
  scheduleVercelChecks,
  type VercelCheckSummary,
  type VercelConnection as Connection,
  type VercelRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const VERCEL_MARK = { kind: "connector", id: "vercel" } as const;

const PERMISSION_SEPARATORS = /(?<=[:,])/;

function PermissionName({ value }: { value: string }) {
  return (
    <>
      {value.split(PERMISSION_SEPARATORS).map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </>
  );
}

const collectionPausedMessage = () =>
  connectorText("providers.vercel.collectionIsPausedUntilAnAdministratorConfirmsThis2");

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** The ten Vercel security checks recorded by each run, shown before the first run and merged with the latest run. */
const VERCEL_TESTS = [
  { ruleId: "vercel-team-owner-count", get title() { return connectorText("providers.vercel.vercelTeamOwnerCountWithinAllowedRange"); } },
  { ruleId: "vercel-leavers-removed", get title() { return connectorText("providers.vercel.peopleWhoLeftAreRemovedFromTheVercel"); } },
  { ruleId: "vercel-saml-sso-enforced", get title() { return connectorText("providers.vercel.samlSingleSignOnEnforcedOnTheVercel"); } },
  { ruleId: "vercel-audit-log-drain-enabled-and-healthy", get title() { return connectorText("providers.vercel.enterpriseAuditLogDrainEnabledAndHealthy"); } },
  { ruleId: "vercel-waf-enabled", get title() { return connectorText("providers.vercel.vercelWebApplicationFirewallEnabledOnEveryProject"); } },
  { ruleId: "vercel-preview-deployment-protection", get title() { return connectorText("providers.vercel.previewDeploymentsProtectedOnEveryNonExemptProject"); } },
  { ruleId: "vercel-git-fork-protection", get title() { return connectorText("providers.vercel.gitForkProtectionEnabledOnEveryGitConnected"); } },
  { ruleId: "vercel-tls-certificates-valid", get title() { return connectorText("providers.vercel.activeTLSCertificatesValidForCustomDomains"); } },
  { ruleId: "vercel-env-no-readable-secrets", get title() { return connectorText("providers.vercel.noSecretEnvironmentVariableStoredReadableOrPlaintext"); } },
  { ruleId: "vercel-production-secrets-separated", get title() { return connectorText("providers.vercel.productionSecretsSeparatedFromPreviewAndDevelopment"); } },
] as const;

type VercelTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<VercelRun["failure"]>, { title: string; description: string }> = {
  token_unreadable: {
    get title() { return connectorText("providers.common.theAPITokenCouldNotBeRead"); },
    get description() { return connectorText("providers.vercel.nothingWasReadCheckThatOPENCOMPLIANCEVERCEL"); },
  },
  token_refused: {
    get title() { return connectorText("providers.vercel.vercelRefusedTheAPIToken"); },
    get description() { return connectorText("providers.vercel.nothingWasReadTheTokenMayHaveExpired3"); },
  },
};

/** How much of the team a check read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<VercelCheckSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function buildTestRows(run: VercelRun | null): VercelTestRow[] {
  const byRule = new Map((run?.checks ?? []).map((check) => [check.ruleId, check]));
  const seen = new Set<string>();
  const rows: VercelTestRow[] = [];

  const fromCheck = (check: VercelCheckSummary, finishedAt: string): VercelTestRow => ({
    ruleId: check.ruleId,
    title: check.title,
    result: check.outcome,
    coverage: COVERAGE_KINDS[check.coverage],
    coverageReasons: check.coverageReasons,
    checkedAt: finishedAt,
    checkId: check.checkId,
  });

  for (const known of VERCEL_TESTS) {
    seen.add(known.ruleId);
    const check = byRule.get(known.ruleId);
    if (check && run) {
      rows.push(fromCheck(check, run.finishedAt));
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
        rows.push(fromCheck(check, run.finishedAt));
      }
    }
  }
  return rows;
}

/**
 * The one notice the page shows, the most pressing first: a refresh that failed and left the last
 * result on screen, a disconnected connection, a run that read nothing, a revoked token, then a
 * permission Vercel did not grant.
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
        title={t("providers.vercel.vercelDataCouldNotBeRefreshed")}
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
        title={t("providers.vercel.vercelIsDisconnected")}
        description={(
          <>
            {t("providers.vercel.scheduledRunsAreStoppedAndEarlierResultsStay12")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunTheChecksAgain")}
          </>
        )}
      />
    );
  }
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (connection.health === "revoked") {
    return (
      <Banner
        status="error"
        role="alert"
        title={t("providers.vercel.vercelRefusedTheAPIToken")}
        description={t("providers.vercel.theTokenMayHaveExpiredOrBeenRevoked")}
      />
    );
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.vercel.vercelDidNotGrant", { v0: missingPermissions.join(", ") })}
        description={t("providers.vercel.checksThatNeedThesePermissionsRecordInsufficientEvidence")}
      />
    );
  }
  return null;
}

function VercelTestsTable({ rows, running }: { rows: readonly VercelTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const resultCell = (row: VercelTestRow) => (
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
  const checkedTime = (row: VercelTestRow) => (
    row.checkedAt
      ? <DateText value={row.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );
  const checkedCell = (row: VercelTestRow) => (
    row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={t("providers.common.openCheck")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{t("providers.common.notRunYet")}</Text>
  );
  const narrowColumns: TableColumn<VercelTestRow>[] = [{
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
  const columns: TableColumn<VercelTestRow>[] = [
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
      aria-label={t("providers.vercel.vercelTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The Vercel team this workspace reads through a read-only Team-scoped Access Token: its tests, schedule and access. */
export default function VercelConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(vercelConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(vercelConnectionKeys.connection(access), connection);
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: vercelConnectionKeys.connection(access), exact: true });
    },
    [access, queryClient],
  );

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runVercelChecks(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleVercelChecks(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "vercel", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.code === "vercel_run_in_progress") {
          toast.failed(t("providers.common.aRunIsAlreadyInProgress2"));
          refresh();
        } else if (error instanceof ApiError && error.code === "connector_disconnected") {
          toast.failed(t("providers.vercel.vercelIsDisconnected"));
          refresh();
        } else if (error instanceof ApiError && error.code === "collection_paused") {
          toast.failed(collectionPausedMessage());
          refresh();
        } else if (error instanceof ApiError && error.status === 404) {
          toast.failed(t("providers.vercel.vercelIsNotConfiguredForThisWorkspace"));
          refresh();
        } else {
          toast.failed(t("providers.vercel.theVercelChecksCouldNotRun"), { retry: runNow });
        }
      },
    });
  }, [startRun, refresh, t, toast]);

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
        let message = t("providers.common.theScheduleCouldNotBeSavedTryAgain");
        if (error instanceof ApiError && error.code === "connector_disconnected") {
          message = t("providers.vercel.vercelIsDisconnected");
        } else if (error instanceof ApiError && error.code === "collection_paused") {
          message = collectionPausedMessage();
        } else if (error instanceof ApiError && error.status === 404) {
          message = t("providers.vercel.vercelIsNotConfiguredForThisWorkspace");
        }
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, t, toast, refresh]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(t("providers.vercel.vercelIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(
          error instanceof ApiError && error.code === "collection_paused"
            ? collectionPausedMessage()
            : t("providers.vercel.vercelCouldNotBeDisconnectedTryAgain"),
        );
      },
    });
  }, [mutateConnection, t, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.vercel.vercelIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(
          error instanceof ApiError && error.code === "collection_paused"
            ? collectionPausedMessage()
            : t("providers.vercel.vercelCouldNotBeReconnectedTryAgain"),
        );
      },
    });
  }, [mutateConnection, t, toast]);

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildTestRows(load.connection.latestRun)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="vercel" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={VERCEL_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.vercel.couldNotLoadTheVercelConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={VERCEL_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="vercel"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.vercel.vercelSecurityChecksCannotRunUntilAnAdministrator")}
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
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label={t("providers.vercel.vercelConnectionActions")}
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
        ]}
      />
    </>
  );

  const refreshFailure = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: refresh,
    }
    : null;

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
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.common.scheduledRunsReadTheTeamAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.vercel.disconnectVercel")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  const run = connection.latestRun;
  const testsDescription = run === null
    ? running
      ? t("providers.common.theFirstRunIsInProgressResultsAppear")
      : scheduleOn
        ? t("providers.vercel.noResultYetTheFirstScheduledRunRecords5")
        : t("providers.vercel.noResultYetRunNowOrEnableThe6")
    : t("providers.vercel.theLatestResultsForTheTeamOpenA");

  return (
    <Page
      type="connection"
      mark={VERCEL_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PageNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={testsDescription}
      >
        <VercelTestsTable rows={testRows} running={running} />
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.vercel.theReadOnlyPermissionsTheTeamScopedAccess")}
      >
        <Rows aria-label={t("providers.vercel.vercelAccess")}>
          {connection.permissions.map((item) => {
            const status = (
              <LifecycleText
                kind="connector_scope"
                state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
              />
            );
            return (
              <ListItem
                key={item.permission}
                align="first-line"
                label={<MachineText><PermissionName value={item.permission} /></MachineText>}
                description={(
                  <TightStack>
                    <Text color="secondary">{item.purpose}</Text>
                    {narrow && status}
                  </TightStack>
                )}
                endContent={narrow ? undefined : status}
              />
            );
          })}
        </Rows>
      </Region>
    </Page>
  );
}
