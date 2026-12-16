import { connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useMemo, useState } from "react";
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
import { cloudflareConnectionKeys, cloudflareConnectionQuery } from "./queries";
import {
  runCloudflareChecks,
  scheduleCloudflareChecks,
  type CloudflareCheckSummary,
  type CloudflareConnection as Connection,
  type CloudflareRun,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const CLOUDFLARE_MARK = { kind: "connector", id: "cloudflare" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Canonical Wave-1 Cloudflare tests, in run order. */
const CLOUDFLARE_TESTS = [
  { ruleId: "cloudflare-account-2fa-enforced", get title() { return connectorText("providers.cloudflare.cloudflareAccountEnforcesTwoFactorAuthentication"); } },
  { ruleId: "cloudflare-admins-2fa", get title() { return connectorText("providers.cloudflare.cloudflareAdministratorsHaveTwoFactorAuthenticationEnabled"); } },
  { ruleId: "cloudflare-all-members-2fa", get title() { return connectorText("providers.cloudflare.everyActiveCloudflareMemberHasTwoFactorAuthentication"); } },
  { ruleId: "cloudflare-super-admin-count", get title() { return connectorText("providers.cloudflare.cloudflareSuperAdministratorCountWithinAllowedRange"); } },
  { ruleId: "cloudflare-leavers-removed", get title() { return connectorText("providers.cloudflare.departedPersonnelAreRemovedFromTheCloudflareAccount"); } },
  { ruleId: "cloudflare-audit-logs-active", get title() { return connectorText("providers.cloudflare.cloudflareAccountAuditLogsV2AreActiveAnd"); } },
  { ruleId: "cloudflare-ssl-mode-full-strict", get title() { return connectorText("providers.cloudflare.activeCloudflareZonesEnforceFullStrictSSLTLS"); } },
  { ruleId: "cloudflare-always-use-https", get title() { return connectorText("providers.cloudflare.activeCloudflareZonesEnableAlwaysUseHTTPS"); } },
  { ruleId: "cloudflare-min-tls-version", get title() { return connectorText("providers.cloudflare.activeCloudflareZonesEnforceMinimumTLS12"); } },
  { ruleId: "cloudflare-waf-managed-rules-enabled", get title() { return connectorText("providers.cloudflare.cloudflareWAFManagedRulesetsAreDeployedAndEnforcing"); } },
] as const;

type CloudflareTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<CloudflareRun["failure"]>, { title: string; description: string }> = {
  token_unreadable: {
    get title() { return connectorText("providers.cloudflare.theAccountAPITokenCouldNotBeRead"); },
    get description() { return connectorText("providers.cloudflare.nothingWasReadCheckThatOPENCOMPLIANCECLOUDFLARE"); },
  },
  token_refused: {
    get title() { return connectorText("providers.cloudflare.cloudflareRefusedTheAccountAPIToken"); },
    get description() { return connectorText("providers.cloudflare.nothingWasReadTheTokenMayHaveExpired2"); },
  },
};

const collectionPausedMessageText = () => connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");

/** How much of the account and zones a check read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<CloudflareCheckSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function buildTestRows(run: CloudflareRun | null): CloudflareTestRow[] {
  const byRule = new Map((run?.checks ?? []).map((check) => [check.ruleId, check]));
  const seen = new Set<string>();
  const rows: CloudflareTestRow[] = [];

  const fromCheck = (check: CloudflareCheckSummary, finishedAt: string, fallbackTitle: string): CloudflareTestRow => ({
    ruleId: check.ruleId,
    title: check.title || fallbackTitle,
    result: check.outcome,
    coverage: COVERAGE_KINDS[check.coverage],
    coverageReasons: check.coverageReasons,
    checkedAt: finishedAt,
    checkId: check.checkId || null,
  });

  for (const known of CLOUDFLARE_TESTS) {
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
 * The one notice the page shows, the most pressing first: a refresh failure that left the last
 * result on screen, a disconnected connection, a run that read nothing, then a permission
 * Cloudflare did not grant.
 */
function PageNotice({ connection, refreshFailure }: {
  connection: Connection;
  refreshFailure: { loadedAt: string | null; retry: () => void } | null;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const run = connection.latestRun;
  const missingPermissions = connection.permissions
    .filter((permission) => permission.granted === false)
    .map((permission) => permission.permission);

  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={tProvider("providers.cloudflare.cloudflareDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt ?? undefined}
        description={refreshFailure.loadedAt ? undefined : tProvider("providers.common.tryAgain")}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title={tProvider("providers.cloudflare.cloudflareIsDisconnected")}
        description={<><Trans ns="evidence-connectors" i18nKey="providers.cloudflare.cloudflareReconnect" components={{ part0: <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> }} /></>} />
    );
  }
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner status="warning" role="status" title={tProvider("providers.cloudflare.cloudflareDidNotGrant", { v0: missingPermissions.join(", ") })}
        description={tProvider("providers.cloudflare.checksThatNeedItRecordInsufficientEvidenceUntil")} />
    );
  }
  return null;
}

function CloudflareTestsTable({ rows, running }: { rows: readonly CloudflareTestRow[]; running: boolean }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const resultCell = (row: CloudflareTestRow) => (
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
  const checkedTime = (row: CloudflareTestRow) => (
    row.checkedAt
      ? <DateText value={row.checkedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );
  const checkedCell = (row: CloudflareTestRow) => (
    row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <ActionLink isFlush href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>
  );
  const narrowColumns: TableColumn<CloudflareTestRow>[] = [{
    key: "test",
    header: tProvider("providers.common.test"),
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <ActionLink href={evidenceHref(row.checkId)} label={tProvider("providers.common.openCheck2")} />}
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<CloudflareTestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => <TextLink href={testHref(row.ruleId)}>{row.title}</TextLink>,
    },
    { key: "result", header: tProvider("providers.common.result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: tProvider("providers.common.checked"), width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.cloudflare.cloudflareTests")}
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The Cloudflare account this workspace reads through a read-only Account API Token: its tests, schedule and access. */
export default function CloudflareConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(cloudflareConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(cloudflareConnectionKeys.connection(access), connection);
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: cloudflareConnectionKeys.connection(access), exact: true });
    },
    [access, queryClient],
  );
  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runCloudflareChecks(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleCloudflareChecks(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "cloudflare", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(tProvider("providers.common.runStarted")),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.code === "cloudflare_run_in_progress") {
          toast.failed(tProvider("providers.common.aRunIsAlreadyInProgress2"));
          refresh();
        } else if (error instanceof ApiError && error.code === "connector_disconnected") {
          toast.failed(tProvider("providers.cloudflare.cloudflareIsDisconnected"));
          refresh();
        } else if (error instanceof ApiError && error.code === "collection_paused") {
          toast.failed(collectionPausedMessageText());
          refresh();
        } else if (error instanceof ApiError && error.status === 404) {
          toast.failed(tProvider("providers.cloudflare.cloudflareIsNotConfiguredForThisWorkspace"));
          refresh();
        } else {
          toast.failed(tProvider("providers.cloudflare.theCloudflareChecksCouldNotRun"), { retry: runNow });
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
        toast.done(change.enabled ? tProvider("providers.common.scheduleSaved") : tProvider("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = error instanceof ApiError && error.code === "connector_disconnected"
          ? tProvider("providers.cloudflare.cloudflareIsDisconnected")
          : error instanceof ApiError && error.code === "collection_paused"
            ? collectionPausedMessageText()
            : error instanceof ApiError && error.status === 404
              ? tProvider("providers.cloudflare.cloudflareIsNotConfiguredForThisWorkspace")
              : tProvider("providers.common.theScheduleCouldNotBeSavedTryAgain");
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
        toast.done(tProvider("providers.cloudflare.cloudflareIsDisconnected2"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(
          error instanceof ApiError && error.code === "collection_paused"
            ? collectionPausedMessageText()
            : tProvider("providers.cloudflare.cloudflareCouldNotBeDisconnectedTryAgain"),
        );
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(tProvider("providers.cloudflare.cloudflareIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(
          error instanceof ApiError && error.code === "collection_paused"
            ? collectionPausedMessageText()
            : tProvider("providers.cloudflare.cloudflareCouldNotBeReconnectedTryAgain"),
        );
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection.latestRun)
      : []),
    [load],
  );

  if (load.kind === "loading") return <WorkspacePending view="cloudflare" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={CLOUDFLARE_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={tProvider("providers.cloudflare.couldNotLoadTheCloudflareConnection")}
          description={tProvider("providers.common.theConnectionAndTheLatestResultCouldNot2")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={CLOUDFLARE_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="cloudflare"
          labelledBy={headingId}
          access={access}
          consequence={tProvider("providers.cloudflare.cloudflareSecurityChecksCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
  const runLabel = connection.latestRun ? tProvider("providers.common.runAgain") : tProvider("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label={tProvider("providers.common.enableSchedule")} variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button label={runLabel} variant="secondary" isLoading={starting || running}
        isDisabled={starting || running || disconnected} onClick={runNow} />
      <PageHeaderMenu label={tProvider("providers.cloudflare.cloudflareConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: tProvider("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
          {
            label: tProvider("providers.common.disableSchedule"), isDisabled: savingSchedule,
            onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
          },
          { type: "divider" as const },
        ] : []),
        ...connectionHeaderLinks,
        { type: "divider" as const },
        ...(disconnected
          ? [{ label: tProvider("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
          : [{
            label: tProvider("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
      ]} />
    </>
  );

  const refreshFailure = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: refresh,
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={tProvider("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={tProvider("providers.common.account")}>
          {connection.target ? <MachineText>{connection.target}</MachineText> : tProvider("providers.common.notAvailable")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.schedule")}>
          {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : tProvider("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.latestRun")}>
          {connection.running ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : tProvider("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.nextRun")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? tProvider("providers.common.stopped") : tProvider("providers.common.notScheduled")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle={tProvider("providers.cloudflare.scheduledRunsReadTheCloudflareAccountAtThis")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={tProvider("providers.cloudflare.disconnectCloudflare")}
          description={tProvider("providers.common.noNewRunStartsIncludingScheduledRunsEvery2")}
          actionLabel={tProvider("providers.common.disconnect")}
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
      mark={CLOUDFLARE_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PageNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region title={tProvider("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={tProvider("providers.cloudflare.automatedSecurityChecksForTheConnectedCloudflareAccount")}>
        <CloudflareTestsTable rows={testRows} running={running} />
      </Region>

      <Region title={tProvider("providers.common.access")} description={tProvider("providers.cloudflare.theReadOnlyPermissionsTheAccountAPIToken")}>
        <Rows aria-label={tProvider("providers.cloudflare.cloudflareAccess")}>
          {connection.permissions.map((permission) => (
            <ListItem
              key={permission.permission}
              label={<MachineText>{permission.permission}</MachineText>}
              description={permission.purpose}
              endContent={<LifecycleText kind="connector_scope" state={permission.granted === null ? "unchecked" : permission.granted ? "granted" : "missing"} />}
            />
          ))}
        </Rows>
      </Region>
    </Page>
  );
}
