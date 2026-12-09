import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { resolveRunUnsetSettings } from "../connectors/runCoverage";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError, isAuthError } from "../shared/apiError";
import { reasonText, testHref } from "../test-catalog/display";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineFacts,
  InlineRow,
  MachineText,
  Page,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  SettingCode,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { CellPendingSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import KandjiManagedComputers from "./KandjiManagedComputers";
import KandjiNotice, { PARAMETER_NAMES, type DataFailure } from "./KandjiNotice";
import { kandjiConnectionKeys, kandjiConnectionQuery, kandjiTestsQuery } from "./queries";
import {
  FILEVAULT_RULE_ID,
  runKandjiCheck,
  scheduleKandjiCheck,
  type KandjiConnection as Connection,
  type KandjiPermission,
  type KandjiRun,
} from "./transport";

const KANDJI_MARK = { kind: "connector", id: "kandji" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "ready";

/** The shipped critical check that runs on Kandji (Iru). */
const KANDJI_TESTS = [
  {
    ruleId: FILEVAULT_RULE_ID,
    title: "FileVault disk encryption enabled on managed Macs",
  },
] as const;

/** Server environment settings that enable the Kandji (Iru) connector for one workspace. */
const SERVER_SETTINGS = [
  {
    name: "OPEN_COMPLIANCE_KANDJI_WORKSPACE",
    purpose: "The private workspace ID that owns this connector (never demo).",
  },
  {
    name: "OPEN_COMPLIANCE_KANDJI_URL",
    purpose: "Official tenant API origin (https://{subdomain}.api.kandji.io, .api.eu.kandji.io, .api.iru.com, or .api.eu.iru.com) with no path, query, or port.",
  },
  {
    name: "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
    purpose: "Path to a regular server file (64 KiB max) holding the read-only Bearer API token, read fresh per run and never stored or logged.",
  },
] as const;

const ACCESS_DESCRIPTION_SETUP =
  "Create the API token under a dedicated service admin account (deleting the user who created an API token deletes all tokens they created) and grant only the read-only GET permissions below (confirm exact toggle labels under Access → API tokens on your tenant). Never grant Device FileVault recovery key, Device bypass code, Device recovery password, or any write permission. Kandji (Iru) enforces 10,000 requests per hour per tenant shared across all tokens; if Prism endpoints return HTTP 404, ask your Customer Success Manager to enable API and Prism access.";

const ACCESS_DESCRIPTION_CONNECTED =
  "The read-only GET permissions the Bearer API token needs, and whether the latest run was allowed under each one. Create the token under a dedicated service admin account, never grant Device FileVault recovery key or write permissions, and note the shared 10,000 requests per hour tenant rate limit (contact your Customer Success Manager if Prism access returns HTTP 404).";

type KandjiTestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<KandjiRun["filevault"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, targetId: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = targetId
    ? entry.scopes.filter((scope) => scope.targetId === targetId)
    : entry.scopes;
  if (matching.length === 0) return undefined;
  return [...matching].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): KandjiTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: KandjiTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): KandjiTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.apiHost);
    const run = connection.latestRun;
    const isFilevault = ruleId === FILEVAULT_RULE_ID;
    const assessment = run && isFilevault ? run.filevault : null;
    const summary = run && !run.failure && isFilevault
      ? `${run.filevault.encrypted} of ${run.filevault.inScope} encrypted`
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (run && assessment && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((run.checkId !== "" && scope.checkId === run.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary,
        status: "ready",
        result: assessment.outcome,
        coverage: COVERAGE_KINDS[assessment.coverage],
        coverageReasons: assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          assessment.missingParameters,
          (name) => PARAMETER_NAMES[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: run.checkId || null,
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary: null,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        unsetSettings: scope.unsetSettings,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary: null,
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
      summary: null,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of KANDJI_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "kandji" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function KandjiTestsTable({ rows, running }: { rows: readonly KandjiTestRow[]; running: boolean }) {
  const resultCell = (row: KandjiTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable" || row.result === null) {
      return <Text color="secondary">Not available</Text>;
    }
    return (
      <TightStack>
        <CheckResultBadge result={row.result} />
        {row.coverage && (
          <CoverageText
            coverage={row.coverage}
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined}
          />
        )}
      </TightStack>
    );
  };

  const checkedTime = (row: KandjiTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: KandjiTestRow) => {
    if (row.status === "loading") return <CellPendingSkeleton />;
    if (row.status === "unavailable") return <Text color="secondary">Not available</Text>;
    return row.checkedAt ? (
      <TightStack>
        <DateText value={row.checkedAt} withTime />
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>;
  };

  const narrowColumns: TableColumn<KandjiTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {(row.summary || time) && <InlineFacts items={[row.summary, time]} />}
          <InlineRow>
            {resultCell(row)}
            {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<KandjiTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {row.summary && <Text type="supporting" color="secondary">{row.summary}</Text>}
        </TightStack>
      ),
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Kandji (Iru) tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AccessRegion({ permissions, description }: {
  permissions: readonly KandjiPermission[];
  description: string;
}) {
  const narrow = useIsNarrow();
  return (
    <Region
      title="Access"
      meta={permissions.length === 1 ? "1 permission" : `${permissions.length} permissions`}
      description={description}
    >
      <Rows aria-label="Kandji (Iru) permissions">
        {permissions.map((item) => {
          const status = (
            <LifecycleText
              kind="connector_scope"
              state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
            />
          );
          return (
            <ListItem
              key={item.permission}
              label={<MachineText>{item.permission}</MachineText>}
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
  );
}

function ServerConfigurationRegion() {
  return (
    <Region
      title="Server configuration"
      description="The server administrator sets these three environment variables and mounts the API token file read-only before starting Open Compliance."
    >
      <Rows aria-label="Kandji (Iru) server settings">
        {SERVER_SETTINGS.map((setting) => (
          <ListItem
            key={setting.name}
            label={<SettingCode value={setting.name} />}
            description={<Text color="secondary">{setting.purpose}</Text>}
          />
        ))}
      </Rows>
    </Region>
  );
}

function scheduleErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return "Kandji (Iru) is disconnected.";
    if (error.code === "invalid_schedule_interval") return "Enter a whole number from 1 to 168 hours.";
    if (error.status === 404) return "Kandji (Iru) is not configured for this workspace.";
  }
  return "The schedule could not be saved. Try again.";
}

/** The Kandji (Iru) tenant this workspace reads through a Bearer API token: its test, managed Macs and access. */
export default function KandjiConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(kandjiConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 401
        ? { kind: "loading" }
        : query.error instanceof ApiError && query.error.status === 403
          ? { kind: "unavailable" }
          : { kind: "error" }
      : { kind: "loading" };
  const configured = load.kind === "ready" && load.connection.configured;
  const testsQuery = useQuery(kandjiTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  const wasRunning = useRef(false);
  const isRunning = load.kind === "ready" && load.connection.configured && load.connection.running;
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: kandjiConnectionKeys.tests(access), exact: true });
    }
    wasRunning.current = isRunning;
  }, [access, isRunning, queryClient]);

  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(kandjiConnectionKeys.connection(access), connection);
      void queryClient.invalidateQueries({ queryKey: kandjiConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: kandjiConnectionKeys.connection(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: kandjiConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runKandjiCheck(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleKandjiCheck(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "kandji", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          if (error.code === "kandji_run_in_progress") {
            toast.failed("A run is already in progress");
          } else if (error.code === "connector_disconnected") {
            toast.failed("Kandji (Iru) is disconnected");
          } else if (error.code === "collection_paused") {
            toast.failed("Collection is paused until an administrator confirms this restored installation.");
          } else {
            toast.failed("The Kandji (Iru) check could not run.");
          }
          refresh();
          return;
        }
        if (error instanceof ApiError && error.status === 404) {
          toast.failed("Kandji (Iru) is not configured for this workspace.");
          refresh();
          return;
        }
        toast.failed("The Kandji (Iru) check could not run.", { retry: runNow });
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
        const message = scheduleErrorMessage(error);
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
        toast.done("Kandji (Iru) is disconnected.");
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError("Kandji (Iru) could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Kandji (Iru) is connected again."),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed("Kandji (Iru) could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="kandji" />;
  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={KANDJI_MARK} actions={null}>
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>The Kandji (Iru) connection is not available</Heading>}
          description="Only an operator of this workspace can see the Kandji (Iru) connection."
        />
      </Page>
    );
  }
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={KANDJI_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Kandji (Iru) connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={KANDJI_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Kandji (Iru)"
          labelledBy={headingId}
          access={access}
          consequence="FileVault disk encryption checks and the shared Kandji (Iru) device roster cannot run until the server administrator connects a Kandji (Iru) tenant with a read-only Bearer API token file."
        />
        <ServerConfigurationRegion />
        {connection.permissions.length > 0 && (
          <AccessRegion
            permissions={connection.permissions}
            description={ACCESS_DESCRIPTION_SETUP}
          />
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
        <Button label="Enable schedule" variant="secondary" isDisabled={savingSchedule || disconnected} onClick={openSchedule} />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label="Kandji (Iru) connection actions"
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
        <MetadataListItem label="Tenant">
          {connection.apiHost ? <MachineText>{connection.apiHost}</MachineText> : "Not available"}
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
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read the Kandji (Iru) tenant at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Kandji (Iru)?"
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
      mark={KANDJI_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<KandjiNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="Every test that runs on Kandji (Iru). Open a test to inspect its history and settings."
      >
        <KandjiTestsTable rows={testRows} running={running} />
      </Region>

      <KandjiManagedComputers
        parameters={connection.parameters}
        filevault={completedRun?.filevault ?? null}
        hasRun={run !== null}
        disconnected={disconnected}
      />

      <AccessRegion
        permissions={connection.permissions}
        description={ACCESS_DESCRIPTION_CONNECTED}
      />
    </Page>
  );
}
