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
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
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
import { EntryPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import { cloudflareConnectionKeys, cloudflareConnectionQuery, cloudflareTestsQuery } from "./queries";
import {
  runCloudflareChecks,
  scheduleCloudflareChecks,
  type CloudflareCheckSummary,
  type CloudflareConnection as Connection,
  type CloudflareRun,
} from "./transport";

const CLOUDFLARE_MARK = { kind: "connector", id: "cloudflare" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Canonical Wave-1 Cloudflare tests, in run order. */
const CLOUDFLARE_TESTS = [
  { ruleId: "cloudflare-account-2fa-enforced", title: "Cloudflare account enforces two-factor authentication" },
  { ruleId: "cloudflare-admins-2fa", title: "Cloudflare administrators have two-factor authentication enabled" },
  { ruleId: "cloudflare-all-members-2fa", title: "Every active Cloudflare member has two-factor authentication enabled" },
  { ruleId: "cloudflare-super-admin-count", title: "Cloudflare Super Administrator count within allowed range" },
  { ruleId: "cloudflare-leavers-removed", title: "Departed personnel are removed from the Cloudflare account" },
  { ruleId: "cloudflare-audit-logs-active", title: "Cloudflare account Audit Logs v2 are active and readable" },
  { ruleId: "cloudflare-ssl-mode-full-strict", title: "Active Cloudflare zones enforce Full (strict) SSL/TLS mode" },
  { ruleId: "cloudflare-always-use-https", title: "Active Cloudflare zones enable Always Use HTTPS" },
  { ruleId: "cloudflare-min-tls-version", title: "Active Cloudflare zones enforce Minimum TLS 1.2 or 1.3" },
  { ruleId: "cloudflare-waf-managed-rules-enabled", title: "Cloudflare WAF Managed Rulesets are deployed and enforcing" },
] as const;

type CloudflareTestRow = {
  ruleId: string;
  title: string;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

type CatalogLoadState = "loading" | "error" | "ready";

type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

/** Why a run read nothing, in the words the setup guide uses. */
const FAILURES: Record<NonNullable<CloudflareRun["failure"]>, { title: string; description: string }> = {
  token_unreadable: {
    title: "The Account API Token could not be read",
    description: "Nothing was read. Check that OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE names a readable file that holds the token, then run again.",
  },
  token_refused: {
    title: "Cloudflare refused the Account API Token",
    description: "Nothing was read. The token may have expired or been revoked: create a new read-only Account API Token as the setup guide describes, then run again.",
  },
};

const COLLECTION_PAUSED_MESSAGE = "Collection is paused until an administrator confirms this restored installation.";

/** How much of the account and zones a check read, as the shared coverage text words it. */
const COVERAGE_KINDS: Record<CloudflareCheckSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  return [...entry.scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): CloudflareTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const run = connection.latestRun;
  const runChecks = new Map((run?.checks ?? []).map((check) => [check.ruleId, check]));
  const seen = new Set<string>();
  const rows: CloudflareTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): CloudflareTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry);
    const summary = runChecks.get(ruleId);
    if (run && summary && (!scope || timestampMs(run.finishedAt) >= timestampMs(scope.checkedAt))) {
      return {
        ruleId,
        title: entry?.title ?? (summary.title || fallbackTitle),
        status: "ready",
        result: summary.outcome,
        coverage: COVERAGE_KINDS[summary.coverage],
        coverageReasons: summary.coverageReasons,
        checkedAt: run.finishedAt,
        checkId: summary.checkId,
      };
    }
    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }
    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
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
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of CLOUDFLARE_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const check of run?.checks ?? []) {
    if (!seen.has(check.ruleId)) {
      seen.add(check.ruleId);
      rows.push(toRow(check.ruleId, check.title));
    }
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "cloudflare" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

/**
 * The one notice the page shows, the most pressing first: a refresh or test-catalog failure,
 * a disconnected connection, a run that read nothing, then a permission Cloudflare did not grant.
 */
function PageNotice({ connection, dataFailure }: {
  connection: Connection;
  dataFailure: DataFailure | null;
}) {
  const run = connection.latestRun;
  const missingPermissions = connection.permissions
    .filter((permission) => permission.granted === false)
    .map((permission) => permission.permission);

  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner status="error" role="alert"
          title="Cloudflare data could not be refreshed and the tests catalog could not be loaded"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <Banner status="warning" role="status" title="Cloudflare data and the tests catalog could not be refreshed"
          description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner status="warning" role="status" title="Cloudflare data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <Banner status="warning" role="status" title="The tests catalog could not be refreshed"
          description={dataFailure.testsLoadedAt
            ? <>Showing test results loaded at <DateText value={dataFailure.testsLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <Banner status="error" role="alert" title="The tests catalog could not be loaded"
          description="Results for tests that read Cloudflare could not be loaded. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />} />
      );
    }
  }
  if (connection.disconnected) {
    return (
      <Banner status="warning" role="status" title="Cloudflare is disconnected"
        description={<>Scheduled runs are stopped and earlier results stay. Reconnect Cloudflare on <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run checks again.</>} />
    );
  }
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner status="warning" role="status" title={`Cloudflare did not grant ${missingPermissions.join(", ")}`}
        description="Checks that need it record insufficient evidence until an administrator adds the permission to the Account API Token." />
    );
  }
  return null;
}

function CloudflareTestsTable({ rows, running }: { rows: readonly CloudflareTestRow[]; running: boolean }) {
  const resultCell = (row: CloudflareTestRow) => {
    if (row.status === "loading") {
      return <EntryPendingSkeleton label="" />;
    }
    if (row.status === "unavailable" || row.result === null) {
      return <Text color="secondary">Not available</Text>;
    }
    return (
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
  };
  const checkedTime = (row: CloudflareTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );
  const checkedCell = (row: CloudflareTestRow) => {
    if (row.status === "loading") {
      return <EntryPendingSkeleton label="" />;
    }
    if (row.status === "unavailable") {
      return <Text color="secondary">Not available</Text>;
    }
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };
  const narrowColumns: TableColumn<CloudflareTestRow>[] = [{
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
  const columns: TableColumn<CloudflareTestRow>[] = [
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
      aria-label="Cloudflare tests"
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
  const configured = load.kind === "ready" && load.connection.configured;
  const testsQuery = useQuery(cloudflareTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";
  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(cloudflareConnectionKeys.connection(access), connection);
      void queryClient.invalidateQueries({ queryKey: cloudflareConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: cloudflareConnectionKeys.connection(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: cloudflareConnectionKeys.tests(access), exact: true });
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
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.code === "cloudflare_run_in_progress") {
          toast.failed("A run is already in progress");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "connector_disconnected") {
          toast.failed("Cloudflare is disconnected");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "collection_paused") {
          toast.failed(COLLECTION_PAUSED_MESSAGE);
          refresh();
        } else if (error instanceof ControlApiError && error.status === 404) {
          toast.failed("Cloudflare is not configured for this workspace.");
          refresh();
        } else {
          toast.failed("The Cloudflare checks could not run.", { retry: runNow });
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
          ? "Cloudflare is disconnected"
          : error instanceof ControlApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : error instanceof ControlApiError && error.status === 404
              ? "Cloudflare is not configured for this workspace."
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
        toast.done("Cloudflare is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError(
          error instanceof ControlApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : "Cloudflare could not be disconnected. Try again.",
        );
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Cloudflare is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed(
          error instanceof ControlApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : "Cloudflare could not be reconnected. Try again.",
        );
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="cloudflare" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={CLOUDFLARE_MARK} actions={null}>
        <Banner status="error" role="alert" title={<Heading level={2}>Could not load the Cloudflare connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />} />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={CLOUDFLARE_MARK} headingId={headingId} actions={null}>
        <NotSetUp capability="Cloudflare" labelledBy={headingId} access={access}
          consequence="Cloudflare security checks cannot run until the server administrator connects a Cloudflare account with a read-only Account API Token." />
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
      <PageHeaderMenu label="Cloudflare connection actions" items={[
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

  const facts = (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Account">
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
          subtitle="Scheduled runs read the Cloudflare account at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)} />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Cloudflare?"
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
      mark={CLOUDFLARE_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<PageNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="Automated security checks for the connected Cloudflare account and its active zones. Open a test to inspect its history and settings.">
        <CloudflareTestsTable rows={testRows} running={running} />
      </Region>

      <Region title="Access" description="The read-only permissions the Account API Token needs, and whether the latest run was allowed each one.">
        <Rows aria-label="Cloudflare access">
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
