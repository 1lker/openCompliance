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
import { ApiError, type WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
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
import JamfProManagedMacs from "./JamfProManagedMacs";
import JamfProNotice, { PARAMETER_NAMES, type DataFailure } from "./JamfProNotice";
import { jamfProConnectionKeys, jamfProConnectionQuery, jamfProTestsQuery } from "./queries";
import {
  ANTIMALWARE_RULE_ID,
  FILEVAULT_RULE_ID,
  runJamfProCheck,
  scheduleJamfProCheck,
  type JamfProConnection as Connection,
  type JamfProPrivilege,
  type JamfProRun,
} from "./transport";

const JAMF_PRO_MARK = { kind: "connector", id: "jamf_pro" } as const;

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };
type CatalogLoadState = "loading" | "error" | "ready";

/** The two shipped critical checks that run on Jamf Pro. */
const JAMF_PRO_TESTS = [
  {
    ruleId: FILEVAULT_RULE_ID,
    title: "FileVault enabled on managed Macs",
  },
  {
    ruleId: ANTIMALWARE_RULE_ID,
    title: "Approved anti-malware or EDR installed on managed Macs",
  },
] as const;

type JamfProTestRow = {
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

const COVERAGE_KINDS: Record<JamfProRun["filevault"]["coverage"], Coverage> = {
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

function resolveRunUnsetSettings(
  coverageReasons: readonly CoverageReason[],
  scope: TestScopeState | undefined,
  scopeMatchesRun: boolean,
  missingParameters: readonly string[],
): readonly string[] | undefined {
  if (!coverageReasons.includes("setting_not_set")) return undefined;
  if (scopeMatchesRun && scope?.unsetSettings && scope.unsetSettings.length > 0) {
    return scope.unsetSettings;
  }
  if (missingParameters.length > 0) {
    return missingParameters.map((name) => PARAMETER_NAMES[name] ?? name);
  }
  return undefined;
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): JamfProTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: JamfProTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): JamfProTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.serverHost);
    const run = connection.latestRun;
    const isFilevault = ruleId === FILEVAULT_RULE_ID;
    const isAntimalware = ruleId === ANTIMALWARE_RULE_ID;
    const assessment = run ? (isFilevault ? run.filevault : isAntimalware ? run.antimalware : null) : null;
    const summary = run && !run.failure
      ? isFilevault
        ? `${run.filevault.encrypted} of ${run.filevault.inScope} encrypted`
        : isAntimalware
          ? `${run.antimalware.installed} of ${run.antimalware.inScope} installed`
          : null
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (run && assessment && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && Number.isFinite(runFinishedAt)
        && timestampMs(scope.checkedAt) === runFinishedAt;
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
        ),
        checkedAt: run.finishedAt,
        // `JamfProRun.checkId` stores only `jamf-pro.filevault-enabled`'s check ID; other rules link solely from a matching catalog scope.
        checkId: isFilevault ? run.checkId : (scopeMatchesRun ? (scope.checkId ?? null) : null),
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

  for (const known of JAMF_PRO_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "jamf_pro" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function JamfProTestsTable({ rows, running }: { rows: readonly JamfProTestRow[]; running: boolean }) {
  const resultCell = (row: JamfProTestRow) => {
    if (row.status === "loading") {
      return <CellPendingSkeleton />;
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
            detail={row.coverageReasons.length > 0 ? reasonText(row.coverageReasons, row.unsetSettings) : undefined}
          />
        )}
      </TightStack>
    );
  };

  const checkedTime = (row: JamfProTestRow) => (
    row.status !== "ready"
      ? null
      : row.checkedAt
        ? <DateText value={row.checkedAt} withTime />
        : running
          ? <LifecycleText kind="connector_run" state="running" />
          : null
  );

  const checkedCell = (row: JamfProTestRow) => {
    if (row.status === "loading") {
      return <CellPendingSkeleton />;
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

  const narrowColumns: TableColumn<JamfProTestRow>[] = [{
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

  const columns: TableColumn<JamfProTestRow>[] = [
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
      aria-label="Jamf Pro tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AccessRegion({ privileges, description }: {
  privileges: readonly JamfProPrivilege[];
  description: string;
}) {
  const narrow = useIsNarrow();
  return (
    <Region
      title="Access"
      meta={privileges.length === 1 ? "1 privilege" : `${privileges.length} privileges`}
      description={description}
    >
      <Rows aria-label="Jamf Pro privileges">
        {privileges.map((item) => {
          const status = (
            <LifecycleText
              kind="connector_scope"
              state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
            />
          );
          return (
            <ListItem
              key={item.privilege}
              label={<MachineText>{item.privilege}</MachineText>}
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

function scheduleErrorMessage(error: unknown): string {
  if (error instanceof ControlApiError) {
    if (error.code === "connector_disconnected") return "Jamf Pro is disconnected.";
    if (error.code === "invalid_schedule_interval") return "Enter a whole number from 1 to 168 hours.";
    if (error.status === 404) return "Jamf Pro is not configured for this workspace.";
  }
  return "The schedule could not be saved. Try again.";
}

/** The Jamf Pro server this workspace reads through an API client: its tests, managed Macs and access. */
export default function JamfProConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(jamfProConnectionQuery(access));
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
  const testsQuery = useQuery(jamfProTestsQuery(access, configured));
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
      void queryClient.invalidateQueries({ queryKey: jamfProConnectionKeys.tests(access), exact: true });
    }
    wasRunning.current = isRunning;
  }, [access, isRunning, queryClient]);

  /** A started run and a saved schedule return the connection; it replaces the cached one. */
  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(jamfProConnectionKeys.connection(access), connection);
      void queryClient.invalidateQueries({ queryKey: jamfProConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );
  const refresh = useCallback(
    () => {
      void queryClient.invalidateQueries({ queryKey: jamfProConnectionKeys.connection(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: jamfProConnectionKeys.tests(access), exact: true });
    },
    [access, queryClient],
  );

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runJamfProCheck(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleJamfProCheck(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "jamf_pro", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session or a refusal goes to sign-in or refusal through the query client's session scope.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.status === 409) {
          if (error.code === "jamf_pro_run_in_progress") {
            toast.failed("A run is already in progress");
          } else if (error.code === "connector_disconnected") {
            toast.failed("Jamf Pro is disconnected");
          } else if (error.code === "collection_paused") {
            toast.failed("Collection is paused until an administrator confirms this restored installation.");
          } else {
            toast.failed("The Jamf Pro checks could not run.");
          }
          refresh();
          return;
        }
        if (error instanceof ControlApiError && error.status === 404) {
          toast.failed("Jamf Pro is not configured for this workspace.");
          refresh();
          return;
        }
        toast.failed("The Jamf Pro checks could not run.", { retry: runNow });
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
        toast.done("Jamf Pro is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError("Jamf Pro could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Jamf Pro is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed("Jamf Pro could not be reconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" && load.connection.configured
      ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
      : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="jamf-pro" />;
  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={JAMF_PRO_MARK} actions={null}>
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>The Jamf Pro connection is not available</Heading>}
          description="Only an operator of this workspace can see the Jamf Pro connection."
        />
      </Page>
    );
  }
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={JAMF_PRO_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Jamf Pro connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={JAMF_PRO_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Jamf Pro"
          labelledBy={headingId}
          access={access}
          consequence="The FileVault and anti-malware checks cannot run until the server administrator connects a Jamf Pro 11.30.0 or later server with a read-only API client."
        />
        {connection.privileges.length > 0 && (
          <AccessRegion
            privileges={connection.privileges}
            description="The read-only API role privilege the API client needs. Grant it when the connection is set up."
          />
        )}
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
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label="Jamf Pro connection actions"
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
        <MetadataListItem label="Server">
          {connection.serverHost ? <MachineText>{connection.serverHost}</MachineText> : "Not available"}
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
          subtitle="Scheduled runs read the Jamf Pro server at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Jamf Pro?"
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
      mark={JAMF_PRO_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<JamfProNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="Every test that runs on Jamf Pro. Open a test to inspect its history and settings."
      >
        <JamfProTestsTable rows={testRows} running={running} />
      </Region>

      <JamfProManagedMacs
        filevaultParameters={connection.filevaultParameters}
        antimalwareParameters={connection.antimalwareParameters}
        filevault={completedRun?.filevault ?? null}
        antimalware={completedRun?.antimalware ?? null}
        hasRun={run !== null}
        disconnected={disconnected}
      />

      <AccessRegion
        privileges={connection.privileges}
        description="The read-only API role privilege the API client needs, and whether the latest run was allowed to read computer inventory."
      />
    </Page>
  );
}
