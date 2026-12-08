import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useId, useMemo, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { evidenceHref } from "../overview-workflow/workflowState";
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
import { vercelConnectionKeys, vercelConnectionQuery } from "./queries";
import {
  runVercelChecks,
  scheduleVercelChecks,
  type VercelCheckSummary,
  type VercelConnection as Connection,
  type VercelRun,
} from "./transport";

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

const COLLECTION_PAUSED_MESSAGE =
  "Collection is paused until an administrator confirms this restored installation as production.";

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

/** The ten Vercel security checks recorded by each run, shown before the first run and merged with the latest run. */
const VERCEL_TESTS = [
  { ruleId: "vercel-team-owner-count", title: "Vercel team Owner count within allowed range" },
  { ruleId: "vercel-leavers-removed", title: "People who left are removed from the Vercel team" },
  { ruleId: "vercel-saml-sso-enforced", title: "SAML Single Sign-On enforced on the Vercel team" },
  { ruleId: "vercel-audit-log-drain-enabled-and-healthy", title: "Enterprise Audit Log Drain enabled and healthy" },
  { ruleId: "vercel-waf-enabled", title: "Vercel Web Application Firewall enabled on every project" },
  { ruleId: "vercel-preview-deployment-protection", title: "Preview deployments protected on every non-exempt project" },
  { ruleId: "vercel-git-fork-protection", title: "Git Fork Protection enabled on every Git-connected project" },
  { ruleId: "vercel-tls-certificates-valid", title: "Active TLS certificates valid for custom domains" },
  { ruleId: "vercel-env-no-readable-secrets", title: "No secret environment variable stored readable or plaintext" },
  { ruleId: "vercel-production-secrets-separated", title: "Production secrets separated from preview and development" },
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
    title: "The API token could not be read",
    description: "Nothing was read. Check that OPEN_COMPLIANCE_VERCEL_TOKEN_FILE names a readable file that holds the token, then run again.",
  },
  token_refused: {
    title: "Vercel refused the API token",
    description: "Nothing was read. The token may have expired or been revoked: create a new Team-scoped Access Token for the Viewer service account as the setup guide describes, then run again.",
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
  const run = connection.latestRun;
  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);

  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Vercel data could not be refreshed"
        description={refreshFailure.loadedAt
          ? <>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>
          : "Try again."}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Vercel is disconnected"
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect Vercel on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the checks again.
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
        title="Vercel refused the API token"
        description="The token may have expired or been revoked: replace it with a new Team-scoped Access Token for the Viewer service account as the setup guide describes, then run again."
      />
    );
  }
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Vercel did not grant ${missingPermissions.join(", ")}`}
        description="Checks that need these permissions record insufficient evidence until the token's service account has the required read access."
      />
    );
  }
  return null;
}

function VercelTestsTable({ rows, running }: { rows: readonly VercelTestRow[]; running: boolean }) {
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
        {row.checkId && <Link href={evidenceHref(row.checkId)} hasUnderline>Open check</Link>}
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );
  const narrowColumns: TableColumn<VercelTestRow>[] = [{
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
  const columns: TableColumn<VercelTestRow>[] = [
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
      aria-label="Vercel tests"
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
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        // An ended session or a refusal goes to the sign-in or the refusal through the query client's session scope.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.code === "vercel_run_in_progress") {
          toast.failed("A run is already in progress");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "connector_disconnected") {
          toast.failed("Vercel is disconnected");
          refresh();
        } else if (error instanceof ControlApiError && error.code === "collection_paused") {
          toast.failed(COLLECTION_PAUSED_MESSAGE);
          refresh();
        } else if (error instanceof ApiError && error.status === 404) {
          toast.failed("Vercel is not configured for this workspace.");
          refresh();
        } else {
          toast.failed("The Vercel checks could not run.", { retry: runNow });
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
        let message = "The schedule could not be saved. Try again.";
        if (error instanceof ControlApiError && error.code === "connector_disconnected") {
          message = "Vercel is disconnected";
        } else if (error instanceof ControlApiError && error.code === "collection_paused") {
          message = COLLECTION_PAUSED_MESSAGE;
        } else if (error instanceof ApiError && error.status === 404) {
          message = "Vercel is not configured for this workspace.";
        }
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
        toast.done("Vercel is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError(
          error instanceof ControlApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : "Vercel could not be disconnected. Try again.",
        );
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Vercel is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed(
          error instanceof ControlApiError && error.code === "collection_paused"
            ? COLLECTION_PAUSED_MESSAGE
            : "Vercel could not be reconnected. Try again.",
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

  if (load.kind === "loading") return <WorkspacePending view="vercel" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={VERCEL_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Vercel connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={VERCEL_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Vercel"
          labelledBy={headingId}
          access={access}
          consequence="Vercel security checks cannot run until the server administrator connects a Vercel team with a read-only Team-scoped Access Token."
        />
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
        label="Vercel connection actions"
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

  const refreshFailure = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: refresh,
    }
    : null;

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
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read the team at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Vercel?"
          description="No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      )}
    </>
  );

  const run = connection.latestRun;
  const testsDescription = run === null
    ? running
      ? "The first run is in progress. Results appear here when it finishes."
      : scheduleOn
        ? "No result yet. The first scheduled run records results for the team."
        : "No result yet. Run now, or enable the schedule, to record results for the team."
    : "The latest results for the team. Open a test to inspect its history and settings.";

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
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={testsDescription}
      >
        <VercelTestsTable rows={testRows} running={running} />
      </Region>

      <Region
        title="Access"
        description="The read-only permissions the Team-scoped Access Token needs, and whether the latest run was allowed each one."
      >
        <Rows aria-label="Vercel access">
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
