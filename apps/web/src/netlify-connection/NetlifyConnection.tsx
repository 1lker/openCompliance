import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useMemo, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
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
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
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
import { netlifyConnectionKeys, netlifyConnectionQuery } from "./queries";
import {
  runNetlifyChecks,
  scheduleNetlifyChecks,
  type NetlifyCheckSummary,
  type NetlifyConnection as Connection,
  type NetlifyRun,
} from "./transport";

const NETLIFY_MARK = { kind: "connector", id: "netlify" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Every Netlify rule in display order, shown before the first run records results. */
const NETLIFY_TESTS = [
  { ruleId: "netlify-owner-count", title: "Netlify team Owner count within allowed range" },
  { ruleId: "netlify-owner-roster-approved", title: "Only approved accounts hold the Netlify Owner role" },
  { ruleId: "netlify-leavers-removed", title: "People who left are removed from Netlify teams" },
  { ruleId: "netlify-account-audit-log-active", title: "Netlify team audit log is active" },
  { ruleId: "netlify-site-https-enforced", title: "Every active Netlify site enforces HTTPS" },
  { ruleId: "netlify-site-tls-certificate-valid", title: "Every Netlify custom-domain site has a valid TLS certificate" },
  { ruleId: "netlify-env-sensitive-vars-marked-secret", title: "Sensitive Netlify environment variables are marked secret" },
  { ruleId: "netlify-env-production-secrets-isolated", title: "Production Netlify secrets are isolated from non-production contexts" },
  { ruleId: "netlify-secrets-scanning-not-disabled", title: "Netlify build-time secret scanning is not disabled" },
  { ruleId: "netlify-database-backups-current", title: "Netlify Database backups are current" },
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
    title: "The API token could not be read",
    description: "Nothing was read. Check that OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE names a readable file that holds the token, then run again.",
  },
  token_refused: {
    title: "Netlify refused the API token",
    description: "Nothing was read. The token may have expired or been revoked: create a new Personal Access Token as the setup guide describes, replace the token file, then run again.",
  },
};

/** How much of the Netlify team the check read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<NetlifyCheckSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

const COLLECTION_PAUSED_MESSAGE = "Collection is paused until an administrator confirms this restored installation.";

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
  if (refreshFailure) {
    return (
      <Banner status="warning" role="status" title="Netlify data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />} />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title="Netlify is disconnected"
        description={<>Scheduled runs are stopped and earlier results stay. Reconnect Netlify on <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run checks again.</>} />
    );
  }
  const run = connection.latestRun;
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner status="warning" role="status" title={`Netlify did not allow ${missingPermissions.join(", ")}`}
        description="Checks that need missing role permissions record insufficient evidence until a Team Owner token is configured." />
    );
  }
  if (connection.readOnlyWarning.trim().length > 0) {
    return (
      <Banner status="warning" role="status" title="Netlify tokens are not read-only"
        description={connection.readOnlyWarning} />
    );
  }
  return null;
}

function NetlifyTestsTable({ rows, running }: { rows: readonly NetlifyTestRow[]; running: boolean }) {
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
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );
  const narrowColumns: TableColumn<NetlifyTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];
  const columns: TableColumn<NetlifyTestRow>[] = [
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
      kind="log"
      aria-label="Netlify tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The Netlify team this workspace reads with a Personal Access Token: its tests, schedule and access. */
export default function NetlifyConnection({ access }: { access: WorkspaceAccess }) {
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
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session or a refusal goes to sign-in or refusal through the query client's session scope.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.code === "netlify_run_in_progress") {
          toast.failed("A run is already in progress");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "connector_disconnected") {
          toast.failed("Netlify is disconnected");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "collection_paused") {
          toast.failed(COLLECTION_PAUSED_MESSAGE);
          refresh();
        } else if (error instanceof ApiError && error.status === 404) {
          toast.failed("Netlify is not set up on this server.");
          refresh();
        } else {
          toast.failed("The Netlify checks could not run.", { retry: runNow });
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
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        const message = error instanceof ControlApiError && error.code === "connector_disconnected"
          ? "Netlify is disconnected"
          : error instanceof ControlApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : error instanceof ApiError && error.status === 404
              ? "Netlify is not set up on this server."
              : "The schedule could not be saved. Try again.";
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
        toast.done("Netlify is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.code === "collection_paused") {
          setDisconnectError(COLLECTION_PAUSED_MESSAGE);
          refresh();
        } else {
          setDisconnectError("Netlify could not be disconnected. Try again.");
        }
      },
    });
  }, [mutateConnection, refresh, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Netlify is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.code === "collection_paused") {
          toast.failed(COLLECTION_PAUSED_MESSAGE);
          refresh();
        } else {
          toast.failed("Netlify could not be reconnected. Try again.");
        }
      },
    });
  }, [mutateConnection, refresh, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection.latestRun) : []),
    [load],
  );

  if (load.kind === "loading") return <WorkspacePending view="netlify" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={NETLIFY_MARK} actions={null}>
        <Banner status="error" role="alert" title={<Heading level={2}>Could not load the Netlify connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />} />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={NETLIFY_MARK} headingId={headingId} actions={null}>
        <NotSetUp capability="Netlify" labelledBy={headingId} access={access}
          consequence="Netlify security checks cannot run until the server administrator connects a Netlify team with a Personal Access Token." />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  // DESIGN.md pattern 18: Run now before the first run, Run again after it.
  const runLabel = connection.latestRun ? "Run again" : "Run now";

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button label="Enable schedule" variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button label={runLabel} variant="secondary" isLoading={starting || running}
        isDisabled={starting || running || disconnected} onClick={runNow} />
      <PageHeaderMenu label="Netlify connection actions" items={[
        ...(scheduleOn ? [
          { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
          {
            label: "Disable schedule", isDisabled: savingSchedule,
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
            label: "Disconnect", variant: "destructive" as const, isDisabled: togglingConnection,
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
    : "The Netlify team role permissions each read needs, and whether the latest run was allowed each one.";

  const notice = (
    <PageNotice
      connection={connection}
      missingPermissions={missingPermissions}
      refreshFailure={refreshFailure}
    />
  );

  const facts = (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Team">
          {connection.target ? <MachineText>{connection.target}</MachineText> : "Not available"}
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {connection.schedule?.enabled ? intervalText(connection.schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {connection.running ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun ? <DateText value={connection.latestRun.finishedAt} withTime /> : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? "Stopped" : "Not scheduled"}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {editingSchedule && (
        <ScheduleDialog enabled={scheduleOn} intervalHours={intervalHours} busy={savingSchedule} error={scheduleError}
          subtitle="Scheduled runs read the team at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Netlify?"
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
      mark={NETLIFY_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={run === null
          ? running
            ? "The first run is in progress. Results appear here when it finishes."
            : scheduleOn
              ? "No results yet. The first scheduled run records results for the team."
              : "No results yet. Run now, or enable the schedule, to record results for the team."
          : "Latest results for the team. Open a test to inspect its history and settings."}>
        <NetlifyTestsTable rows={testRows} running={running} />
      </Region>

      <Region title="Access" description={accessDescription}>
        <Rows aria-label="Netlify access">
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
